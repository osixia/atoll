// Package creation connects the separate creation tool to the desktop importer.
// Only the session account can use it. It accepts bounded Protobuf intentions
// and a basename in a fixed staging directory, never a command or arbitrary path.
package creation

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	creationv1 "github.com/osixia/atoll/ui/internal/creationproto/v1"
	"github.com/osixia/atoll/ui/internal/personal"
	"github.com/osixia/atoll/ui/internal/seqpacket"
)

const version = 1

var ErrUnavailable = errors.New("Ouvrez Osixia Atoll pour ajouter cet îlot à cet ordinateur.")

// Incoming is also the directory read by the usual Add dialog.
func Incoming() string { return filepath.Join(personal.Space(), "incoming") }

func socketPath() (string, error) {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if !filepath.IsAbs(base) {
		return "", ErrUnavailable
	}
	return filepath.Join(base, "osixia-atoll-creation", "import.sock"), nil
}

func validFile(name string) bool {
	return name != "" && len(name) <= 255 && name == filepath.Base(name) && !strings.ContainsAny(name, "/\\\x00\r\n") && strings.HasSuffix(name, ".atoll")
}

// Handler reports policy availability and invokes the ordinary importer.
type Handler func(context.Context, *creationv1.Request, func(*creationv1.Response)) *creationv1.Response

func Serve(ctx context.Context, handler Handler) error {
	path, err := socketPath()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("unsafe creation directory")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Getuid()) {
		return errors.New("creation directory belongs to another account")
	}
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("creation importer already running")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("unsafe creation socket")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	// Bound concurrent clients, including idle or incomplete requests.
	slots := make(chan struct{}, 8)
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); serve(ctx, conn, handler) }()
		default:
			conn.Close()
		}
	}
}

func serve(parent context.Context, conn *net.UnixConn, handler Handler) {
	defer conn.Close()
	if uid, err := seqpacket.PeerUID(conn); err != nil || uid != uint32(os.Getuid()) {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Minute)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var req creationv1.Request
	if seqpacket.Read(conn, &req) != nil || req.ProtocolVersion != version ||
		(req.Action != creationv1.Action_ACTION_STATUS && req.Action != creationv1.Action_ACTION_IMPORT) ||
		(req.Action == creationv1.Action_ACTION_STATUS && req.File != "") ||
		(req.Action == creationv1.Action_ACTION_IMPORT && !validFile(req.File)) {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	// No second request is permitted. EOF or extra input revokes the import.
	go func() { var extra [1]byte; _, _ = conn.Read(extra[:]); cancel() }()
	send := func(response *creationv1.Response) {
		response.ProtocolVersion = version
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if seqpacket.Write(conn, response) != nil {
			cancel()
		}
	}
	response := handler(ctx, &req, send)
	response.Done = true
	send(response)
}

// Call keeps one connection for an import. Cancellation and desktop shutdown
// both terminate it; there is no polling or automatic retry of an import.
func Call(ctx context.Context, req *creationv1.Request, progress func(*creationv1.Response)) (*creationv1.Response, error) {
	path, err := socketPath()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	raw, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unixpacket", path)
	if err != nil {
		return nil, ErrUnavailable
	}
	conn := raw.(*net.UnixConn)
	defer conn.Close()
	if uid, err := seqpacket.PeerUID(conn); err != nil || uid != uint32(os.Getuid()) {
		return nil, ErrUnavailable
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	req.ProtocolVersion = version
	if err := seqpacket.Write(conn, req); err != nil {
		return nil, ErrUnavailable
	}
	for {
		var response creationv1.Response
		if err := seqpacket.Read(conn, &response); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, ErrUnavailable
		}
		if response.ProtocolVersion != version {
			return nil, ErrUnavailable
		}
		if response.Done {
			if response.Error != "" {
				return nil, errors.New(response.Error)
			}
			return &response, nil
		}
		if progress != nil {
			progress(&response)
		}
	}
}
