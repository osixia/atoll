package updater

import "time"

// healthRemaining is what is left at now of a trial that ends at deadline,
// both since a start of the system, where nothing tells one start from
// another (Windows): more than a whole trial left is that of a former start,
// ended by it. One restarted at the same age gets a trial at most.
func healthRemaining(deadline, now int64) time.Duration {
	remaining := time.Duration(deadline - now)
	if remaining <= 0 || remaining > healthWindow {
		return 0
	}
	return remaining
}
