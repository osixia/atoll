// Package clipboard defines the bounded, text-only clipboard transport.
// It never accesses the host desktop clipboard.
package clipboard

import (
	"context"
	"errors"
	"github.com/osixia/atoll/contracts/clipboard/text"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/frame"
	clipboardv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/clipboard/v1"
)

const MaxText = text.MaxText
const MaxFrame = text.MaxFrame
const Lifetime = text.Lifetime
const Timeout = text.Timeout

// Check rejects invalid encodings and invisible controls, including terminal
// escapes and bidi overrides. Newlines and tabs remain ordinary text.
func Check(b []byte) error {
	return text.Check(b)
}

// Sockets lives under the root-owned agent directory, accessible to its
// sandbox even with ProtectHome=yes. The agent gives it to its session UID.
const Sockets = "/run/osixia-atoll/clipboard"

func Socket(id string) string {
	return filepath.Join(Sockets, id+".sock")
}

// Call authenticates the viewer before sending any content. On WRITE the
// caller owns the returned connection: closing it revokes the lease.
func Call(ctx context.Context, path string, uid int, req *clipboardv1.Request) (*clipboardv1.Response, net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	var c net.Conn
	var err error
	// A viewer just launched has not bound its socket yet. Retry only the
	// missing listener, never an operation whose result could have been lost.
	for {
		c, err = (&net.Dialer{}).DialContext(ctx, "unix", path)
		if err == nil || !(errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)) {
			break
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*clipboardv1.Response, net.Conn, error) { c.Close(); return nil, nil, err }
	peer, err := agentipc.PeerUID(c)
	if err != nil || int(peer) != uid {
		return fail(errors.New("clipboard peer refused"))
	}
	_ = c.SetDeadline(time.Now().Add(Timeout))
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err := frame.Write(c, req, MaxFrame); err != nil {
		return fail(err)
	}
	var reply clipboardv1.Response
	if err := frame.Read(c, &reply, MaxFrame, nil); err != nil {
		return fail(err)
	}
	if !reply.Ok {
		return fail(errors.New("Copiez du texte dans la fenêtre ouverte, puis réessayez. Son système doit permettre l’échange de texte."))
	}
	_ = c.SetDeadline(time.Time{})
	return &reply, c, nil
}

// Backend operates only on the guest, never on GTK's host clipboard.
// Write supplies text until ctx ends, and returns when it is offered.
type Backend interface {
	Read(context.Context) ([]byte, error)
	Write(context.Context, []byte) error
}

// Serve accepts root alone, with at most four bounded connections. Each
// bounded; WRITE is kept alive by the agent and expires even if it disappears.
func Serve(ctx context.Context, path string, backend Backend) error {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if errors.Is(err, syscall.EADDRINUSE) {
		probe, dialErr := net.DialTimeout("unix", path, 100*time.Millisecond)
		if probe != nil {
			probe.Close()
		}
		info, statErr := os.Lstat(path)
		if errors.Is(dialErr, syscall.ECONNREFUSED) && statErr == nil && info.Mode()&os.ModeSocket != 0 {
			st, ok := info.Sys().(*syscall.Stat_t)
			if ok && int(st.Uid) == os.Getuid() {
				if os.Remove(path) == nil {
					l, err = net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
				}
			}
		}
	}
	if err != nil {
		return err
	}
	defer l.Close()
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	// Bound all connections, including live leases. A lease does not block
	// later READs after the person copied something else in this guest.
	busy := make(chan struct{}, 4)
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return err
		}
		uid, err := agentipc.PeerUID(c)
		if err != nil || uid != 0 {
			c.Close()
			continue
		}
		select {
		case busy <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() { defer func() { <-busy }(); defer c.Close(); serve(ctx, c, backend) }()
	}
}

func serve(ctx context.Context, c *net.UnixConn, backend Backend) {
	ctx, cancel := context.WithTimeout(ctx, Lifetime)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(Timeout))
	var req clipboardv1.Request
	if frame.Read(c, &req, MaxFrame, nil) != nil {
		return
	}
	reply := &clipboardv1.Response{}
	switch req.Action {
	case clipboardv1.Request_ACTION_READ:
		if len(req.Text) != 0 {
			return
		}
		readCtx, done := context.WithTimeout(ctx, Timeout)
		defer done()
		b, err := backend.Read(readCtx)
		defer clear(b)
		if err == nil && Check(b) == nil {
			reply.Ok = true
			reply.Text = b
		}
		_ = frame.Write(c, reply, MaxFrame)
	case clipboardv1.Request_ACTION_WRITE:
		defer clear(req.Text)
		if Check(req.Text) != nil {
			return
		}
		if backend.Write(ctx, req.Text) != nil {
			return
		}
		reply.Ok = true
		if frame.Write(c, reply, MaxFrame) != nil {
			return
		}
		_ = c.SetDeadline(time.Now().Add(Lifetime))
		// EOF, any additional byte, or timeout revokes the current contents.
		var b [1]byte
		_, _ = c.Read(b[:])
	}
}
