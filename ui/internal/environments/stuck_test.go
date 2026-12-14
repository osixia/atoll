package environments

import (
	"context"
	"testing"
	"time"
)

// slowStop is a guest that takes its time to close, until released.
type slowStop struct {
	*Simulated
	release chan struct{}
}

func (s *slowStop) Stop(ctx context.Context, id string) error {
	<-s.release
	return s.Simulated.Stop(ctx, id)
}

func stuckNow(m *Manager, id string) bool {
	for _, s := range m.Statuses() {
		if s.ID == id {
			return s.Stuck
		}
	}
	return false
}

// A close that lasts is said stuck while it goes on waiting; once the guest
// closes by itself, nothing more is asked.
func TestLongCloseIsSaidStuckWhileWaiting(t *testing.T) {
	before := stuckAfter
	stuckAfter = 10 * time.Millisecond
	defer func() { stuckAfter = before }()
	engine := &slowStop{Simulated: &Simulated{}, release: make(chan struct{})}
	m := &Manager{Engine: engine}
	if err := m.Prepare(context.Background(), "debian"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error)
	go func() { done <- m.Control(context.Background(), "debian", ReleaseStop) }()
	deadline := time.Now().Add(2 * time.Second)
	for !stuckNow(m, "debian") {
		if time.Now().After(deadline) {
			t.Fatal("a close that lasts is not said stuck")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(engine.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if stuckNow(m, "debian") {
		t.Fatal("still said stuck once closed")
	}
}
