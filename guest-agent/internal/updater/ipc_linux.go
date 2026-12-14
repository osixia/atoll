package updater

import (
	"context"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
)

func Dial(ctx context.Context) (Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", Socket)
	if err != nil {
		return nil, err
	}
	u := c.(*net.UnixConn)
	raw, err := u.SyscallConn()
	if err != nil {
		u.Close()
		return nil, err
	}
	var peer *syscall.Ucred
	err = raw.Control(func(fd uintptr) { peer, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
	if err != nil || peer == nil || peer.Uid != 0 {
		u.Close()
		return nil, errRefused
	}
	return u, nil
}

// ServeSocket uses only systemd's inherited listener; it never unlinks or
// opens a socket under a path that a session could substitute.
func ServeSocket(ctx context.Context) error {
	if os.Geteuid() != 0 || os.Getenv("LISTEN_FDS") != "1" || os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return errRefused
	}
	f := os.NewFile(3, "update-listener")
	ln, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return err
	}
	u, ok := ln.(*net.UnixListener)
	if !ok {
		ln.Close()
		return errRefused
	}
	defer u.Close()
	if u.Addr().String() != Socket {
		return errRefused
	}
	store := &Store{Base: DefaultBase}
	stop := context.AfterFunc(ctx, func() { u.Close() })
	defer stop()
	for ctx.Err() == nil {
		due := store.Expire()
		if due.IsZero() {
			due = time.Now().Add(3 * time.Second)
		}
		_ = u.SetDeadline(due)
		c, err := u.AcceptUnix()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if store.Expire().IsZero() {
					return nil
				}
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		_ = c.SetDeadline(time.Now().Add(60 * time.Second))
		store.Serve(c)
		c.Close()
	}
	return nil
}
