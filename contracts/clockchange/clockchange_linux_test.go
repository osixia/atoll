package clockchange

import (
	"context"
	"testing"
	"time"
)

// Nothing is told while the clock is not set, and the channel closes at the
// end.
func TestFollowEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	changed, err := Follow(ctx)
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
