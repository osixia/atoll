package sysvm

import "time"

// A system VM that stops, falls silent or does not start is started again,
// without end, on our ISO as in an added session: the computer never takes
// its function back by itself (ARCHITECTURE.md 11.6.5, « VM qui échoue »).
// Its starts space out while it keeps failing, so that a VM that cannot
// start does not keep the computer busy: RestartFirst after a run, twice as
// long after each run shorter than Stable, up to RestartMax.
const (
	RestartFirst = 2 * time.Second
	RestartMax   = time.Minute
	Stable       = time.Minute
)

// Restarts spaces the starts of a system VM; its zero value is ready.
type Restarts struct {
	delay time.Duration
}

// After tells how long to wait before starting again a VM whose last run
// began at started.
func (r *Restarts) After(started time.Time) time.Duration {
	if r.delay == 0 || time.Since(started) >= Stable {
		r.delay = RestartFirst
	} else {
		r.delay = min(2*r.delay, RestartMax)
	}
	return r.delay
}

// Reset forgets the failures, the VM stopped on purpose.
func (r *Restarts) Reset() { r.delay = 0 }
