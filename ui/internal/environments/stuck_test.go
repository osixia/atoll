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

// An islet stopped by the opening of one of another archipelago is said
// stuck too, and forcing it, which that opening waits for, is not held by it.
func TestStuckWhileAnotherOpensIsForced(t *testing.T) {
	before := stuckAfter
	stuckAfter = 10 * time.Millisecond
	defer func() { stuckAfter = before }()
	ctx := context.Background()
	engine := &slowStop{Simulated: &Simulated{}, release: make(chan struct{})}
	m := &Manager{Engine: engine, Group: func(id string) string { return id }, Release: func(string) Release { return ReleaseStop }}
	if err := m.Prepare(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	opened := make(chan error, 1)
	go func() { opened <- m.Isolate(ctx, "ubuntu") }()
	for deadline := time.Now().Add(5 * time.Second); !stuckNow(m, "debian"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("an islet stopped by an opening is not said stuck")
		}
	}
	killed := make(chan error, 1)
	go func() { killed <- m.Kill(ctx, "debian") }()
	select {
	case err := <-killed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("forcing waits for the opening, which waits for it")
	}
	close(engine.release)
	if err := <-opened; err != nil {
		t.Fatal(err)
	}
	if stuckNow(m, "debian") {
		t.Fatal("still said stuck once off")
	}
}

// The computer locked while an opening waits for an islet to close: the lock
// does not wait for it, and hides what is shown at once.
func TestLockDoesNotWaitForAClose(t *testing.T) {
	ctx := context.Background()
	engine := &slowStop{Simulated: &Simulated{}, release: make(chan struct{})}
	m := &Manager{Engine: engine, Group: func(id string) string { return id }, Release: func(string) Release { return ReleaseStop }}
	if err := m.Prepare(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	if err := m.Show(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	opened := make(chan error, 1)
	go func() { opened <- m.Isolate(ctx, "ubuntu") }()
	releasing := func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.releasing["debian"]
	}
	for deadline := time.Now().Add(5 * time.Second); !releasing(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the opening does not close the other islet")
		}
	}
	locked := make(chan error, 1)
	go func() { locked <- m.Lock(ctx) }()
	select {
	case err := <-locked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lock waits for the close")
	}
	if shown, ok := m.Shown(); ok {
		t.Fatalf("%s still shown, the computer locked", shown.ID)
	}
	close(engine.release)
	if err := <-opened; err != nil {
		t.Fatal(err)
	}
}
