package gateway

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

// SocketOwner is the account of the interface allowed by the socket at path,
// made by systemd and root's alone until osixia-atoll-agent gives it to the
// account it serves (ARCHITECTURE.md 7.1): its owner, in a directory root
// alone can change. None while it is root's, the gateway's own, or not a
// socket. The gateway thus never learns the account from the agent, nor
// from what connects.
func SocketOwner(path string) func() (uint32, bool) {
	self := uint32(os.Getuid())
	return func() (uint32, bool) {
		var dir, socket syscall.Stat_t
		if syscall.Lstat(filepath.Dir(path), &dir) != nil || dir.Mode&syscall.S_IFMT != syscall.S_IFDIR || dir.Uid != 0 || dir.Mode&0o022 != 0 {
			return 0, false
		}
		if syscall.Lstat(path, &socket) != nil || socket.Mode&syscall.S_IFMT != syscall.S_IFSOCK || socket.Uid == 0 || socket.Uid == self {
			return 0, false
		}
		return socket.Uid, true
	}
}

// recheckEvery is how often the account is read again when inotify cannot
// tell its changes.
const recheckEvery = 5 * time.Second

// WatchSocket calls changed when the owner or the mode of the socket at path
// changes, or when it goes, until ctx ends: by inotify, else every
// recheckEvery.
func WatchSocket(ctx context.Context, path string, changed func()) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err == nil {
		if _, err = syscall.InotifyAddWatch(fd, path, syscall.IN_ATTRIB|syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF); err != nil {
			syscall.Close(fd)
		}
	}
	if err != nil {
		log.Printf("interface socket not watched (%v): read every %v", err, recheckEvery)
		ticker := time.NewTicker(recheckEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				changed()
			}
		}
	}
	// Read through the poller of Go: closing ends the read below.
	file := os.NewFile(uintptr(fd), "inotify")
	stop := context.AfterFunc(ctx, func() { file.Close() })
	defer stop()
	buf := make([]byte, 16*(syscall.SizeofInotifyEvent+syscall.NAME_MAX+1))
	for {
		n, err := file.Read(buf)
		if err != nil || n <= 0 {
			return
		}
		changed()
		// The socket gone, its watch ends: nothing is allowed through
		// it any more (SocketOwner).
		for off := 0; off+syscall.SizeofInotifyEvent <= n; {
			e := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[off]))
			if e.Mask&syscall.IN_IGNORED != 0 {
				return
			}
			off += syscall.SizeofInotifyEvent + int(e.Len)
		}
	}
}
