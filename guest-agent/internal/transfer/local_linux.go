package transfer

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	// maxRequest bounds what a command sends: its paths, separated by NUL.
	maxRequest = 1 << 20
	maxPaths   = 4096
)

// SocketPath is the local socket of the guest agent, in the runtime folder of the
// session, which only the user may enter.
func SocketPath() (string, error) {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" || !filepath.IsAbs(dir) {
		return "", errors.New("XDG_RUNTIME_DIR is not set")
	}
	return filepath.Join(dir, "osixia-atoll-send.sock"), nil
}

// Listen serves the requests of the send command until ctx ends. Only
// processes of the same user are answered.
func (m *Manager) Listen(ctx context.Context, path string) error {
	_ = os.Remove(path)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { ln.Close() })
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go m.serveLocal(c)
	}
}

func (m *Manager) serveLocal(c *net.UnixConn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	reply := func(err error) {
		if err != nil {
			fmt.Fprintf(c, "error %s: %v\n", errorCode(err), err)
			return
		}
		fmt.Fprintln(c, "ok")
	}
	if !sameUser(c) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(c, maxRequest+1))
	switch {
	case err != nil:
		reply(err)
		return
	case len(raw) > maxRequest:
		reply(errors.New("request too long"))
		return
	}
	var paths []string
	// A status request never walks files or offers a transfer.
	if bytes.Equal(raw, []byte{0}) {
		if m.sharing.Load() {
			reply(nil)
		} else {
			reply(ErrUnavailable)
		}
		return
	}
	for _, p := range bytes.Split(raw, []byte{0}) {
		if len(p) > 0 {
			paths = append(paths, string(p))
		}
	}
	if len(paths) == 0 || len(paths) > maxPaths {
		reply(fmt.Errorf("%d paths", len(paths)))
		return
	}
	reply(m.Request(paths))
}

func sameUser(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var cred *syscall.Ucred
	_ = raw.Control(func(fd uintptr) {
		cred, err = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	return err == nil && cred != nil && int(cred.Uid) == os.Getuid()
}

// Send is the command side: it gives the paths to the guest agent and returns its
// answer.
func Send(paths []string) error {
	path, err := SocketPath()
	if err != nil {
		return err
	}
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNoService, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	var b bytes.Buffer
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		if strings.ContainsRune(abs, 0) {
			return errors.New("path with a NUL byte")
		}
		b.WriteString(abs)
		b.WriteByte(0)
	}
	if _, err := c.Write(b.Bytes()); err != nil {
		return err
	}
	if err := c.CloseWrite(); err != nil {
		return err
	}
	line, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadString('\n')
	if err != nil {
		return err
	}
	if line = strings.TrimSpace(line); line != "ok" {
		return replyError(line)
	}
	return nil
}

// SendAvailable is a bounded local query used only when a menu opens.
func SendAvailable() bool {
	path, err := SocketPath()
	if err != nil {
		return false
	}
	conn, err := net.DialTimeout("unix", path, 150*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err := conn.Write([]byte{0}); err != nil {
		return false
	}
	if err := conn.(*net.UnixConn).CloseWrite(); err != nil {
		return false
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 128)).ReadString('\n')
	return err == nil && line == "ok\n"
}
