// Package kernelevent receives the uevents of the kernel, which any process
// may receive: a device plugged in or unplugged, a brightness changed. They
// only ask for a reading of what changed, without polling.
package kernelevent

import (
	"bytes"
	"context"
	"syscall"
)

// Watch calls changed for each uevent of the kernel that match
// accepts, which any process may receive. It returns when ctx ends, or at
// once when the uevents cannot be received: the periodic reading then
// remains. Only the kernel is listened to; the event only asks for a
// reading, it carries nothing that is used.
func Watch(ctx context.Context, match func([]byte) bool, changed func()) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.NETLINK_KOBJECT_UEVENT)
	if err != nil {
		return
	}
	// Closing the socket ends the blocking read below.
	go func() { <-ctx.Done(); syscall.Close(fd) }()
	// Group 1 carries the kernel uevents.
	if syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: 1}) != nil {
		return
	}
	buf := make([]byte, 8192)
	for ctx.Err() == nil {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); !ok || sender.Pid != 0 {
			continue
		}
		if match(buf[:n]) {
			changed()
		}
	}
}

// Has tells whether a uevent, NUL-separated KEY=value fields after a
// header, has field.
func Has(event []byte, field string) bool {
	for _, f := range bytes.Split(event, []byte{0}) {
		if string(f) == field {
			return true
		}
	}
	return false
}
