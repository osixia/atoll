package clock

import (
	"context"
	"time"

	"github.com/osixia/atoll/contracts/clockchange"
	"golang.org/x/sys/unix"
)

func follow(ctx context.Context) (<-chan struct{}, error) { return clockchange.Follow(ctx) }

// uptime counts the sleep of the islet, as its time does; not its pauses, at
// the end of which the computer gives the time again.
func uptime() time.Duration {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return time.Since(started)
	}
	return time.Duration(ts.Nano())
}

var started = time.Now()
