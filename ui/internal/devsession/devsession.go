// Package devsession keeps the development tools and compositor independent of
// the interface being tested. It is never used by the normal product session.
package devsession

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/osixia/atoll/ui/internal/seqpacket"
)

const stopTimeout = 5 * time.Second

// Options are supplied by the local development launcher, never by a guest.
type Options struct {
	// Terminal opens only on Super+Enter: the session starts without one.
	Repository, Runtime, Terminal string
}

type child struct {
	cmd  *exec.Cmd
	done chan struct{}
}

// start gives the interface and its bars/viewers a separate process group.
// Development tools do not belong to this group; the guest gateway is a
// system service (ARCHITECTURE.md 7.1), which make dev installs.
func start(path string, args, env []string, dir string, output io.Writer) (*child, error) {
	cmd := exec.Command(path, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, output, output
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
	// Descendants can inherit the output pipes after their parent crashes.
	// Wait must still return so that we can terminate that process group.
	cmd.WaitDelay = 250 * time.Millisecond
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &child{cmd: cmd, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		// A crashed parent may leave bars and viewers alive. Finish them before
		// allowing another interface to take its sockets and instance locks.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		fmt.Fprintf(output, "\n%s stopped: %v\n", filepath.Base(path), err)
		close(c.done)
	}()
	return c, nil
}

func (c *child) running() bool {
	if c == nil {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

func (c *child) stop() error {
	if c == nil {
		return nil
	}
	select {
	case <-c.done:
		return nil
	default:
	}
	_ = c.cmd.Process.Signal(syscall.SIGTERM)
	timer := time.NewTimer(stopTimeout)
	defer timer.Stop()
	select {
	case <-c.done:
		return nil
	case <-timer.C:
		_ = syscall.Kill(-c.cmd.Process.Pid, syscall.SIGKILL)
		timer.Reset(time.Second)
		select {
		case <-c.done:
			return nil
		case <-timer.C:
			return errors.New("previous process did not stop; refusing to start a second interface")
		}
	}
}

func generation(repository string) (string, error) {
	root := filepath.Join(repository, "bin", "dev-session", "releases")
	dir, err := filepath.EvalSymlinks(filepath.Join(repository, "bin", "dev-session", "current"))
	if err != nil {
		return "", err
	}
	if filepath.Dir(dir) != root {
		return "", errors.New("development build is outside releases")
	}
	for _, name := range []string{"osixia-atoll-ui", "osixia-atoll-viewer"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			return "", fmt.Errorf("incomplete development build: %s", name)
		}
	}
	return dir, nil
}

// Serve handles explicit local commands and retries a crashed runtime once.
// Normal exits and startup errors remain available for inspection.
func Serve(ctx context.Context, o Options) error {
	if err := privateDirectory(o.Runtime); err != nil {
		return err
	}
	output, err := openLog(filepath.Join(o.Runtime, "development.log"))
	if err != nil {
		return err
	}
	defer output.Close()
	logger := log.New(output, "development: ", log.LstdFlags)
	socket := filepath.Join(o.Runtime, "development.sock")
	// The session launcher holds the shared prototype lock before reaching here.
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: socket, Net: "unixpacket"})
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := os.Chmod(socket, 0o600); err != nil {
		return err
	}
	stopListening := context.AfterFunc(ctx, func() { ln.Close() })
	defer stopListening()

	baseEnv := os.Environ()
	var uiMu sync.Mutex
	var ui *child
	defer func() {
		uiMu.Lock()
		defer uiMu.Unlock()
		_ = ui.stop()
		ui = nil
	}()
	launch := func() error {
		uiMu.Lock()
		defer uiMu.Unlock()
		// Validate the complete replacement before disturbing the current UI.
		dir, err := generation(o.Repository)
		if err != nil {
			return err
		}
		if err := ui.stop(); err != nil {
			return err
		}
		// The interface reaches the guest gateway of the system, by its
		// default socket: make dev installs it with its package.
		args := []string{"--labwc-config", filepath.Join(o.Runtime, "labwc", "rc.xml"), "--bar-socket", filepath.Join(o.Runtime, "bar.sock")}
		args = append(args, "--vms")
		env := append(withoutPath(baseEnv), "PATH="+dir+":"+os.Getenv("PATH"))
		run := func() (*child, error) {
			return start(filepath.Join(dir, "osixia-atoll-ui"), args, env, o.Repository, output)
		}
		ui, err = run()
		if err == nil {
			logger.Printf("interface started from %s", dir)
			go func(first *child) {
				<-first.done
				// Go exits with status 2 on SIGABRT during a native call.
				if first.cmd.ProcessState == nil || first.cmd.ProcessState.ExitCode() != 2 {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
				uiMu.Lock()
				defer uiMu.Unlock()
				if ui != first || ctx.Err() != nil {
					return
				}
				logger.Print("interface crashed; restarting once")
				next, err := run()
				if err != nil {
					logger.Printf("interface restart failed: %v", err)
					return
				}
				ui = next
			}(ui)
		}
		return err
	}
	terminal := func(args ...string) error {
		// No shell, command arguments or executable paths come from the socket.
		cmd := exec.Command(o.Terminal, args...)
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = o.Repository, baseEnv, output, output
		if err := cmd.Start(); err != nil {
			return err
		}
		go func() { _ = cmd.Wait() }()
		return nil
	}
	if err := launch(); err != nil {
		logger.Printf("interface failed to start: %v; use make dev-session", err)
	}
	logger.Print("ready; Super+Enter opens a terminal; make dev-session rebuilds and restarts")
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		// Commands are serialized, authenticated and bounded. An idle client
		// cannot hold the session beyond the short read deadline.
		uid, err := seqpacket.PeerUID(conn)
		if err != nil || uid != uint32(os.Getuid()) {
			conn.Close()
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		request := new(wrapperspb.StringValue)
		err = seqpacket.Read(conn, request)
		answer := "ok"
		quit := false
		if err == nil {
			switch request.Value {
			case "restart":
				err = launch()
			case "terminal":
				err = terminal()
			case "status":
				uiMu.Lock()
				answer = "interface stopped; make dev-session to restart"
				if ui.running() {
					answer = "interface running"
				}
				uiMu.Unlock()
			case "stop":
				quit = true
			default:
				err = errors.New("unknown development command")
			}
		}
		if err != nil {
			answer = "error: " + err.Error()
			logger.Print(answer)
		}
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_ = seqpacket.Write(conn, wrapperspb.String(answer))
		conn.Close()
		if quit {
			return nil
		}
	}
}

func withoutPath(env []string) []string {
	var result []string
	for _, value := range env {
		if !strings.HasPrefix(value, "PATH=") {
			result = append(result, value)
		}
	}
	return result
}

func privateDirectory(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm() != 0o700 || !ok || stat.Uid != uint32(os.Getuid()) {
		return errors.New("development runtime must be a private directory owned by this account")
	}
	return nil
}

// Request speaks the same strictly decoded Protobuf protocol as the server;
// it does not expose a shell, network port or generic execution capability.
func Request(runtime, command string) (string, error) {
	if err := privateDirectory(runtime); err != nil {
		return "", err
	}
	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: filepath.Join(runtime, "development.sock"), Net: "unixpacket"})
	if err != nil {
		return "", fmt.Errorf("open the Atoll development session first: %w", err)
	}
	defer conn.Close()
	uid, err := seqpacket.PeerUID(conn)
	if err != nil || uid != uint32(os.Getuid()) {
		return "", errors.New("unexpected development server identity")
	}
	_ = conn.SetDeadline(time.Now().Add(2*stopTimeout + 3*time.Second))
	if err := seqpacket.Write(conn, wrapperspb.String(command)); err != nil {
		return "", err
	}
	answer := new(wrapperspb.StringValue)
	if err := seqpacket.Read(conn, answer); err != nil {
		return "", err
	}
	if strings.HasPrefix(answer.Value, "error: ") {
		return "", errors.New(answer.Value)
	}
	return answer.Value, nil
}

// Keep at most two 4 MiB log files, even with a noisy broken interface.
type rotatingLog struct {
	sync.Mutex
	path string
	file *os.File
	size int64
}

func openLog(path string) (*rotatingLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &rotatingLog{path: path, file: f, size: info.Size()}, nil
}

func (l *rotatingLog) Write(p []byte) (int, error) {
	l.Lock()
	defer l.Unlock()
	const limit = 4 * 1024 * 1024
	length := len(p)
	// exec.Cmd writes small chunks; also bound an individual diagnostic write.
	if len(p) > limit {
		p = p[len(p)-limit:]
	}
	if l.size+int64(len(p)) > limit {
		if err := os.Rename(l.path, l.path+".1"); err != nil {
			return 0, err
		}
		l.file.Close()
		f, err := os.OpenFile(l.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return 0, err
		}
		l.file, l.size = f, 0
	}
	n, err := l.file.Write(p)
	l.size += int64(n)
	if err != nil {
		return n, err
	}
	return length, nil
}

func (l *rotatingLog) Close() error {
	l.Lock()
	defer l.Unlock()
	return l.file.Close()
}
