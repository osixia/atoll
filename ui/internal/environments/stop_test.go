package environments

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// deaf is a guest that does not follow a close.
type deaf struct{ *Simulated }

func (d deaf) Stop(ctx context.Context, id string) error {
	return fmt.Errorf("%s ne s’est pas fermé : %w.", name(id), ErrNotClosed)
}

func statusOf(m *Manager, id string) Status {
	for _, s := range m.Statuses() {
		if s.ID == id {
			return s
		}
	}
	return Status{}
}

func TestCloseNotFollowedThenForced(t *testing.T) {
	ctx := context.Background()
	engine := deaf{&Simulated{}}
	m := &Manager{Engine: engine}
	if err := m.Prepare(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	if err := m.Control(ctx, "debian", ReleaseStop); err == nil {
		t.Fatal("a close not followed reports no error")
	}
	if s := statusOf(m, "debian"); !s.Stuck || s.State != StateRunning {
		t.Fatalf("after a close not followed: %+v, want stuck and running", s)
	}
	// Opened again, it closes as usual; not followed again, it is stuck again.
	if err := m.Prepare(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	if s := statusOf(m, "debian"); s.Stuck {
		t.Fatalf("opened again: %+v, want no longer stuck", s)
	}
	_ = m.Control(ctx, "debian", ReleaseStop)
	if err := m.Kill(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	if s := statusOf(m, "debian"); s.Stuck || s.State != StateOff {
		t.Fatalf("after a forced close: %+v, want off", s)
	}
}

// The time of a close over, the islet may be forced; a close given up, not.
func TestNotClosed(t *testing.T) {
	if err := notClosed("debian", context.DeadlineExceeded); !errors.Is(err, ErrNotClosed) {
		t.Fatal(err)
	}
	if err := notClosed("debian", context.Canceled); errors.Is(err, ErrNotClosed) || !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
