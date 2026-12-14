package sysvm

import (
	"context"
	"log"
	"time"
)

// AwaitNeed stops an unneeded VM, including one left by a previous
// agent. needed receives the confirmed stop state and checks the current
// demand. A new demand interrupts the backoff, a redundant wake does not.
// Once stopped, only demand changes or cancellation wake the caller.
func AwaitNeed(ctx context.Context, virsh func(context.Context, []byte, ...string) ([]byte, error), name string, wake <-chan struct{}, needed func(stopped bool) bool) bool {
	stopped := false
	delay := 2 * time.Second
	var again <-chan time.Time
	for ctx.Err() == nil {
		if needed(stopped) {
			return true
		}
		if !stopped && again == nil {
			if err := Stop(ctx, virsh, name); err != nil {
				if ctx.Err() != nil {
					return false
				}
				log.Printf("sysvm: stop %s: %v", name, err)
				again = time.After(delay)
				delay = min(2*delay, time.Minute)
			} else {
				stopped = true
				continue // Recheck demand after the call to libvirt.
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-wake:
		case <-again:
			again = nil
		}
	}
	return false
}
