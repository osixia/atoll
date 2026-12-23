package sysvm

import (
	"context"
	"testing"
	"time"
)

func TestValidClock(t *testing.T) {
	if _, ok := Clock(); !ok {
		t.Fatal("the time of now refused")
	}
	for _, c := range []struct {
		at   time.Time
		want bool
	}{
		{time.Unix(0, 0), false},
		{time.Date(2025, 12, 31, 23, 59, 59, 0, time.UTC), false},
		{time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), true},
		{time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC), true},
		{time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), false},
	} {
		if got := ValidClock(c.at.UnixNano()); got != c.want {
			t.Errorf("%v: %v", c.at, got)
		}
	}
	if ValidClock(-1) || ValidClock(1<<63-1) {
		t.Error("out of bounds accepted")
	}
}

// Nothing is told while the clock is not set, and the channel closes at the
// end.
func TestClockChangesEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	changed, err := ClockChanges(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
		t.Fatal("a change told although the clock was not set")
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case _, open := <-changed:
		if open {
			t.Fatal("a change told at the end")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still following after the end")
	}
}
