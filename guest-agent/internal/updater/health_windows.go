package updater

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
)

var procQueryUnbiasedInterruptTime = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryUnbiasedInterruptTime")

// healthClock is the time since Windows started, pauses excluded, in
// nanoseconds: the civil clock may be set during the trial.
func healthClock() (int64, error) {
	var ticks uint64 // of 100 ns
	if ok, _, err := procQueryUnbiasedInterruptTime.Call(uintptr(unsafe.Pointer(&ticks))); ok == 0 {
		return 0, err
	}
	return int64(ticks) * 100, nil
}

func beginHealth(st *updatev1.State) error {
	now, err := healthClock()
	if err != nil {
		return err
	}
	st.HealthDeadlineMonotonicNs = now + int64(healthWindow)
	return nil
}

func healthDeadline(st *updatev1.State) (time.Time, error) {
	now, err := healthClock()
	if err != nil {
		return time.Time{}, err
	}
	remaining := healthRemaining(st.HealthDeadlineMonotonicNs, now)
	if remaining == 0 {
		return time.Time{}, nil
	}
	return time.Now().Add(remaining), nil
}
