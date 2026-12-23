package sysvm

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// The clock of the system VMs (ARCHITECTURE.md 11.6, « Heure »): each takes
// that of the computer at its start (ClockXML), then osixia-atoll-agent gives
// it again at each connection and each time the clock of the computer is
// set. Never the other way: no VM gives a time.

// The times a system VM takes, both ends checking them: a computer whose
// clock lost its date gives none.
var (
	clockFrom  = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano()
	clockUntil = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano()
)

// ValidClock tells whether nanoseconds since 1970 is a time to give a
// system VM, or for it to take.
func ValidClock(nanoseconds int64) bool {
	return nanoseconds >= clockFrom && nanoseconds < clockUntil
}

// Clock is the time to give a system VM now, false when that of the
// computer is out of bounds.
func Clock() (int64, bool) {
	now := time.Now().UnixNano()
	return now, ValidClock(now)
}

// ClockChanges tells, without queueing more than one, each time the clock of
// the computer is set, by chrony, the distribution or by hand, or the computer
// resumes; not of the small corrections that only slow it or speed it up. The
// kernel tells them itself: a timer due in years is cancelled
// (timerfd_create(2), TFD_TIMER_CANCEL_ON_SET), nothing wakes up meanwhile.
// The channel closes when ctx ends or the timer fails.
func ClockChanges(ctx context.Context) (<-chan struct{}, error) {
	fd, err := unix.TimerfdCreate(unix.CLOCK_REALTIME, unix.TFD_CLOEXEC|unix.TFD_NONBLOCK)
	if err != nil {
		return nil, err
	}
	far := unix.ItimerSpec{Value: unix.NsecToTimespec(clockUntil)}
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
