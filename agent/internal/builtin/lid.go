package builtin

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Lid follows the lid of a laptop: closed, its keyboard does not count
// (ARCHITECTURE.md 2.1). Read from the switch the kernel gives
// (« Lid Switch », SW_LID), its state at once, then its events, without
// asking again and again. Without one, never closed.
type Lid struct {
	closed atomic.Bool
	found  bool
}

// Found tells whether the computer has a lid switch osixia-atoll-agent follows.
func (l *Lid) Found() bool { return l != nil && l.found }

// Closed tells whether the lid is closed now.
func (l *Lid) Closed() bool { return l != nil && l.closed.Load() }

// Keyboard tells whether the computer has a keyboard of its own one can
// type on now: none, the lid closed.
func (l *Lid) Keyboard() bool { return !l.Closed() && Keyboard() }

const (
	evSW  = 0x05
	swLid = 0x00
	// EVIOCGSW(8): the state of the switches, in a word of 64 bits.
	eviocgsw = 2<<30 | 8<<16 | 'E'<<8 | 0x1b
	// The size of struct input_event on 64 bits: a timeval, then type,
	// code and value.
	eventSize = 24
)

// DevInput is where the devices of the input are.
var DevInput = "/dev/input"

// FollowLid follows the lid until ctx ends, telling changed, in its own
// goroutine, each time it opens or closes.
func FollowLid(ctx context.Context, changed func(closed bool)) *Lid {
	l := &Lid{}
	event := lidEvent()
	if event == "" {
		return l
	}
	f, err := os.OpenFile(filepath.Join(DevInput, event), os.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return l
	}
	l.found = true
	var state uint64
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, f.Fd(), eviocgsw, uintptr(unsafe.Pointer(&state))); e == 0 {
		l.closed.Store(state&(1<<swLid) != 0)
	}
	go func() {
		<-ctx.Done()
		f.Close()
	}()
	go func() {
		b := make([]byte, eventSize*16)
		for {
			n, err := f.Read(b)
			if err != nil {
				return
			}
			l.readEvents(b[:n], changed)
		}
	}()
	return l
}

// readEvents handles a batch of input_event records from evdev.
func (l *Lid) readEvents(b []byte, changed func(bool)) {
	for len(b) >= eventSize {
		e := b[:eventSize]
		b = b[eventSize:]
		if binary.LittleEndian.Uint16(e[16:]) != evSW || binary.LittleEndian.Uint16(e[18:]) != swLid {
			continue
		}
		closed := binary.LittleEndian.Uint32(e[20:]) != 0
		if l.closed.Swap(closed) != closed && changed != nil {
			changed(closed)
		}
	}
}

// lidEvent is the name of the event device of the lid switch, empty when
// the computer has none.
func lidEvent() string {
	entries, err := os.ReadDir(Root)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "input") {
			continue
		}
		dir := filepath.Join(Root, e.Name())
		if read(filepath.Join(dir, "name")) != "Lid Switch" {
			continue
		}
		inner, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, i := range inner {
			if strings.HasPrefix(i.Name(), "event") && !strings.ContainsAny(i.Name(), "/.") {
				return i.Name()
			}
		}
	}
	return ""
}
