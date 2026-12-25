package sysvm

import "time"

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
