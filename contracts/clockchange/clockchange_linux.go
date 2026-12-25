// Package clockchange follows the changes of the clock of the machine, without
// polling: for osixia-atoll-agent, the guest gateway and the guest service
// (ARCHITECTURE.md 10.6 and 11.6, « Heure »).
package clockchange

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// never is when the timer is due, which does not count.
var never = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano()

// Follow tells, without queueing more than one, each time the clock of the
// machine is set, by its time service or by hand, or the machine resumes; not of the small corrections that only slow it or speed it up. The
// kernel tells them itself: a timer due in years is cancelled
// (timerfd_create(2), TFD_TIMER_CANCEL_ON_SET), nothing wakes up meanwhile.
// The channel closes when ctx ends or the timer fails.
func Follow(ctx context.Context) (<-chan struct{}, error) {
	fd, err := unix.TimerfdCreate(unix.CLOCK_REALTIME, unix.TFD_CLOEXEC|unix.TFD_NONBLOCK)
	if err != nil {
		return nil, err
	}
	far := unix.ItimerSpec{Value: unix.NsecToTimespec(never)}
	arm := func() error {
		return unix.TimerfdSettime(fd, unix.TFD_TIMER_ABSTIME|unix.TFD_TIMER_CANCEL_ON_SET, &far, nil)
	}
	if err := arm(); err != nil {
		unix.Close(fd)
		return nil, err
	}
	timer := os.NewFile(uintptr(fd), "clock")
	stop := context.AfterFunc(ctx, func() { timer.Close() })
	changed := make(chan struct{}, 1)
	go func() {
		defer close(changed)
		defer timer.Close()
		defer stop()
		var expirations [8]byte
		for {
			// Cancelled, it stays armed and tells the next change too.
			if _, err := timer.Read(expirations[:]); !errors.Is(err, unix.ECANCELED) {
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
