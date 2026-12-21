package updater

import (
	"time"

	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"golang.org/x/sys/unix"
)

// The session can ask timedated to adjust the civil clock. Use the same
// monotonic clock as Go timers, excluding suspend, and bind it to a boot
// so restarting the socket service cannot restart the trial.
func healthClock() (string, int64, error) {
	id, err := readBounded("/proc/sys/kernel/random/boot_id", 37)
	if err != nil || len(id) != 37 || id[36] != '\n' {
		return "", 0, errRefused
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return "", 0, err
	}
	return string(id[:36]), ts.Nano(), nil
}

func beginHealth(st *updatev1.State) error {
	boot, now, err := healthClock()
	if err != nil {
		return err
	}
	st.HealthBootId = boot
	st.HealthDeadlineMonotonicNs = now + int64(healthWindow)
	return nil
}

func healthDeadline(st *updatev1.State) (time.Time, error) {
	boot, now, err := healthClock()
	if err != nil {
		return time.Time{}, err
	}
	// A reboot interrupted the unconfirmed startup. Never compare two
	// different boots' monotonic timestamps or use a civil time fallback.
	if st.HealthBootId != boot || st.HealthDeadlineMonotonicNs <= now {
		return time.Time{}, nil
	}
	remaining := time.Duration(st.HealthDeadlineMonotonicNs - now)
	if remaining > healthWindow {
		return time.Time{}, errRefused
	}
	return time.Now().Add(remaining), nil
}
