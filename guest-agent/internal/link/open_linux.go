package link

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// DefaultDevice is the virtio-serial port of the guest agent channel.
const DefaultDevice = "/dev/virtio-ports/net.osixia.atoll.guest-agent"

// Device opens a virtio-serial port. Non-blocking mode enables deadlines.
func Device(path string) func(context.Context) (Port, error) {
	return func(context.Context) (Port, error) {
		f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		if err := f.SetReadDeadline(time.Time{}); err != nil {
			f.Close()
			return nil, err
		}
		return f, nil
	}
}

// Listen emulates, for development outside a VM, the Unix socket QEMU
// creates for a virtio-serial channel: the guest agent listens on path and the
// gateway connects to it.
func Listen(path string) (func(context.Context) (Port, error), func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	_ = os.Remove(path)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, nil, err
	}
	open := func(ctx context.Context) (Port, error) {
		stop := context.AfterFunc(ctx, func() { _ = ln.SetDeadline(time.Now()) })
		defer stop()
		_ = ln.SetDeadline(time.Time{})
		return ln.AcceptUnix()
	}
	return open, func() { ln.Close() }, nil
}
