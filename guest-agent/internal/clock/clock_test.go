package clock

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// islet is a clock that the test moves away from that of the bubble.
type islet struct {
	mu      sync.Mutex
	offset  time.Duration
	sets    int
	changed chan struct{}
	refused bool
}

func (i *islet) now() time.Time {
	i.mu.Lock()
	defer i.mu.Unlock()
	return time.Now().Add(i.offset)
}

func (i *islet) move(offset time.Duration) {
	i.mu.Lock()
	i.offset = offset
	i.mu.Unlock()
	select {
	case i.changed <- struct{}{}:
	default:
	}
}

func (i *islet) set(_ context.Context, unixMillis int64) error {
	i.mu.Lock()
	i.sets++
	refused := i.refused
	i.mu.Unlock()
	if refused {
		return context.DeadlineExceeded
	}
	i.move(time.Until(time.UnixMilli(unixMillis)))
	return nil
}

func (i *islet) check(t *testing.T, when string, offset time.Duration, sets int) {
	t.Helper()
	synctest.Wait()
	i.mu.Lock()
	defer i.mu.Unlock()
	if (i.offset-offset).Abs() > 10*time.Millisecond || i.sets != sets {
		t.Fatalf("%s: %v away, set %d times; want %v, %d", when, i.offset, i.sets, offset, sets)
	}
}

func keep(t *testing.T, i *islet) *Keeper {
	i.changed = make(chan struct{}, 1)
	k := NewKeeper(i.set)
	start := time.Now()
	k.follow = func(context.Context) (<-chan struct{}, error) { return i.changed, nil }
	k.now, k.up = i.now, func() time.Duration { return time.Since(start) }
	go k.Run(t.Context())
	return k
}

// The clock takes the time given, and comes back to it at once when something
// sets it, then no more often than between.
func TestKeeperPutsBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &islet{}
		k := keep(t, i)
		i.move(-time.Hour)
		i.check(t, "before the computer gives a time", -time.Hour, 0)
		k.Give(time.Now().UnixMilli())
		i.check(t, "given", 0, 1)
		time.Sleep(time.Hour)
		i.move(200 * time.Millisecond)
		i.check(t, "a moment away", 200*time.Millisecond, 1)
		i.move(-365 * 24 * time.Hour)
		i.check(t, "set by a program", 0, 2)
		i.move(time.Hour)
		i.check(t, "set again at once", time.Hour, 2)
		i.move(2 * time.Hour)
		time.Sleep(between)
		i.check(t, "later", 0, 3)
		time.Sleep(time.Hour)
		i.check(t, "nothing more", 0, 3)
	})
}

// The last time given is the one kept, that of a computer whose clock was
// corrected; a clock that cannot be set is not tried on and on.
func TestKeeperFollowsTheComputer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i := &islet{}
		k := keep(t, i)
		k.Give(time.Now().Add(-time.Hour).UnixMilli())
		i.check(t, "computer an hour late", -time.Hour, 1)
		k.Give(time.Now().UnixMilli())
		i.check(t, "computer corrected", 0, 2)
		time.Sleep(time.Hour)
		i.move(time.Hour)
		i.check(t, "set by a program", 0, 3)
		time.Sleep(time.Hour)
		i.mu.Lock()
		i.refused = true
		i.mu.Unlock()
		i.move(time.Hour)
		time.Sleep(time.Hour)
		i.check(t, "refused", time.Hour, 4)
	})
}
