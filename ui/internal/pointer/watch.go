package pointer

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"syscall"
)

// Run watches udev's completed classifications. Kernel add events arrive
// before the device has been identified as a touchpad.
func (s *Service) Run(ctx context.Context, changed func()) {
	watchInput(ctx, "/run/udev/data", func() {
		if s.RefreshTouchpad() {
			changed()
		}
	})
}

func watchInput(ctx context.Context, dir string, refresh func()) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return
	}
	file := os.NewFile(uintptr(fd), "inotify")
	defer file.Close()
	const mask = syscall.IN_MOVED_TO | syscall.IN_MOVED_FROM | syscall.IN_CLOSE_WRITE | syscall.IN_DELETE | syscall.IN_ONLYDIR
	if _, err := syscall.InotifyAddWatch(fd, dir, mask); err != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { file.Close() })
	defer stop()
	refresh() // Cover changes between New and the start of the watch.
	var buf [8192]byte
	for ctx.Err() == nil {
		n, err := file.Read(buf[:])
		if err != nil {
			return
		}
		if inputChanged(buf[:n]) {
			refresh()
		}
	}
}

// Linux input devices have character major 13. Recheck once per batch,
// including when the kernel dropped events.
func inputChanged(events []byte) bool {
	const header = syscall.SizeofInotifyEvent
	for len(events) >= header {
		mask := binary.NativeEndian.Uint32(events[4:])
		size := binary.NativeEndian.Uint32(events[12:])
		if mask&syscall.IN_Q_OVERFLOW != 0 || size > uint32(len(events)-header) {
			return true
		}
		if bytes.HasPrefix(events[header:header+size], []byte("c13:")) {
			return true
		}
		events = events[header+size:]
	}
	return false
}
