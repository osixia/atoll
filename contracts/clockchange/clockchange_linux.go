// Package clockchange follows the changes of the clock of the machine, without
// polling: for osixia-atoll-agent, the guest gateway and the guest service
// (ARCHITECTURE.md 10.6 and 11.6, « Heure »).
package clockchange

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
	"unsafe"
)

// The standard library alone: the guest gateway links this package, and may
// not link another (Makefile, check-gateway-deps). Those of
// timerfd_create(2) and timerfd_settime(2) it does not name.
const (
	clockRealtime  = 0
	timerAbsolute  = 1 << 0 // TFD_TIMER_ABSTIME
	timerCancelled = 1 << 1 // TFD_TIMER_CANCEL_ON_SET
)

// timerSpec is struct itimerspec.
type timerSpec struct{ interval, value syscall.Timespec }

// never is when the timer is due, which does not count.
var never = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano()

// Follow tells, without queueing more than one, each time the clock of the
// machine is set, by its time service or by hand, or the machine resumes; not of the small corrections that only slow it or speed it up. The
// kernel tells them itself: a timer due in years is cancelled
// (timerfd_create(2), TFD_TIMER_CANCEL_ON_SET), nothing wakes up meanwhile.
// The channel closes when ctx ends or the timer fails.
func Follow(ctx context.Context) (<-chan struct{}, error) {
	fd, _, errno := syscall.Syscall(syscall.SYS_TIMERFD_CREATE, clockRealtime, syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if errno != 0 {
		return nil, errno
	}
	far := timerSpec{value: syscall.NsecToTimespec(never)}
	if _, _, errno := syscall.Syscall6(syscall.SYS_TIMERFD_SETTIME, fd, timerAbsolute|timerCancelled, uintptr(unsafe.Pointer(&far)), 0, 0, 0); errno != 0 {
		syscall.Close(int(fd))
		return nil, errno
	}
	timer := os.NewFile(fd, "clock")
	stop := context.AfterFunc(ctx, func() { timer.Close() })
	changed := make(chan struct{}, 1)
	go func() {
		defer close(changed)
		defer timer.Close()
		defer stop()
		var expirations [8]byte
		for {
			// Cancelled, it stays armed and tells the next change too.
			if _, err := timer.Read(expirations[:]); !errors.Is(err, syscall.ECANCELED) {
				return
			}
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	}()
	return changed, nil
}
