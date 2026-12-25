// Package clock keeps the clock of the islet at the time of the computer
// (ARCHITECTURE.md 10.6).
package clock

import (
	"context"
	"log"
	"time"

	"github.com/osixia/atoll/guest-agent/internal/updater"
)

// between is the least time between two times put back: a program that keeps
// setting the clock starts the system part no more often.
const between = 30 * time.Second

// reading is a time the computer gave, in milliseconds since 1970, and when,
// on the clock of up.
type reading struct {
	unixMillis int64
	at         time.Duration
}

// Keeper sets the clock to the time the computer gives, and puts it back
// there when something else in the islet sets it.
type Keeper struct {
	set   func(ctx context.Context, unixMillis int64) error
	given chan reading
	// follow tells each time the clock is set, nil where it is not
	// followed; now is the time of the islet, up a clock nothing sets,
	// which counts the sleep of the islet as its time does; between, the
	// constant. Replaced in the tests.
	follow  func(context.Context) (<-chan struct{}, error)
	now     func() time.Time
	up      func() time.Duration
	between time.Duration
}

// NewKeeper gives a Keeper that sets the clock with set.
func NewKeeper(set func(ctx context.Context, unixMillis int64) error) *Keeper {
	return &Keeper{set: set, given: make(chan reading, 1), follow: follow, now: time.Now, up: uptime, between: between}
}

// Give takes the time the computer gives now, the last one only. It never
// waits, called by one goroutine.
func (k *Keeper) Give(unixMillis int64) {
	select {
	case <-k.given:
	default:
	}
	k.given <- reading{unixMillis, k.up()}
}

// Run sets the clock until ctx ends.
func (k *Keeper) Run(ctx context.Context) {
	changed, err := k.follow(ctx)
	if err != nil {
		log.Printf("time: changes not followed: %v", err)
	}
	var last *reading
	// backAt is when the clock was last put back, nil before; later, the
	// next time it may be.
	var backAt *time.Duration
	var later <-chan time.Time
	// The time passed since the message arrived counts.
	wanted := func() int64 { return last.unixMillis + (k.up() - last.at).Milliseconds() }
	set := func() {
		if err := k.set(ctx, wanted()); err != nil && ctx.Err() == nil {
			log.Printf("time: %v", err)
		}
	}
	putBack := func() {
		if last == nil || k.now().Sub(time.UnixMilli(wanted())).Abs() < updater.Drift {
			return
		}
		now := k.up()
		if backAt != nil && now-*backAt < k.between {
			if later == nil {
				later = time.After(k.between - (now - *backAt))
			}
			return
		}
		backAt = &now
		log.Print("time: set by something else, put back")
		set()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-k.given:
			last = &r
			set()
		case _, open := <-changed:
			if !open {
				changed = nil
				continue
			}
			putBack()
		case <-later:
			later = nil
			putBack()
		}
	}
}
