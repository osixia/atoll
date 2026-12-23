package environments

import (
	"context"
	"errors"
	"testing"
)

// TestLock: the lock of the computer pauses the islets running and closes
// their screens; unlocked, they run and show again, one paused before by
// the person staying paused.
func TestLock(t *testing.T) {
	ctx := context.Background()
	m := &Manager{Engine: &Simulated{}, Release: func(string) Release { return ReleaseNone }}
	_ = m.SetLayout(ctx, Layout{"debian": {"left"}, "ubuntu": {"right"}})
	for _, id := range []string{"debian", "ubuntu"} {
		if err := m.Prepare(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := m.Show(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Control(ctx, "ubuntu", ReleasePause); err != nil {
		t.Fatal(err)
	}
	if err := m.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if !m.Locked() || status(m, "debian") != StatePaused {
		t.Fatalf("locked: %v, debian %s", m.Locked(), status(m, "debian"))
	}
	if _, shown := m.Shown(); shown {
		t.Fatal("a screen left open while locked")
	}
	m.Unlock(ctx)
	if m.Locked() || status(m, "debian") != StateRunning || status(m, "ubuntu") != StatePaused {
		t.Fatalf("unlocked: debian %s, ubuntu %s", status(m, "debian"), status(m, "ubuntu"))
	}
	if e, shown := m.Shown(); !shown || e.ID != "debian" {
		t.Fatal("debian not shown again")
	}
}

type pauseFailureEngine struct {
	Simulated
}

var errPauseFailed = errors.New("pause failed")

func (e *pauseFailureEngine) Pause(ctx context.Context, id string) error {
	if id == "debian" {
		return errPauseFailed
	}
	return e.Simulated.Pause(ctx, id)
}

func TestLockReportsIncompletePause(t *testing.T) {
	ctx := context.Background()
	m := &Manager{Engine: &pauseFailureEngine{}}
	for _, id := range []string{"debian", "ubuntu"} {
		if err := m.Prepare(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Lock(ctx); !errors.Is(err, errPauseFailed) {
		t.Fatalf("lock error: %v", err)
	}
	if !m.Locked() || status(m, "ubuntu") != StatePaused {
		t.Fatal("a failed pause prevented locking or pausing another islet")
	}
	if err := m.Lock(ctx); err == nil {
		t.Fatal("confirmed the pause with an islet still running")
	}
	m.Unlock(ctx)
	if status(m, "ubuntu") != StateRunning {
		t.Fatal("the paused islet did not resume")
	}
}

// TestUnlockResumesIsletPausedByTheAgent: osixia-atoll-agent pauses the islets at
// the lock before the interface sees them; one shown then comes back on
// screen, running, at the unlock.
func TestUnlockResumesIsletPausedByTheAgent(t *testing.T) {
	ctx := context.Background()
	m := &Manager{Engine: &Simulated{}, Release: func(string) Release { return ReleaseNone }}
	_ = m.SetLayout(ctx, Layout{"debian": {"left"}})
	if err := m.Prepare(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	if err := m.Show(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	if err := m.Engine.Pause(ctx, "debian"); err != nil {
		t.Fatal(err)
	}
	if err := m.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	m.Unlock(ctx)
	if status(m, "debian") != StateRunning {
		t.Fatalf("debian %s after the unlock", status(m, "debian"))
	}
	if e, shown := m.Shown(); !shown || e.ID != "debian" {
		t.Fatal("debian not shown again")
	}
}

// Paused for want of room, an islet leaves its screen and stays paused at
// the unlock; the others come back.
func TestHeldIslet(t *testing.T) {
	ctx := context.Background()
	held := ""
	m := &Manager{Engine: &Simulated{}, Release: func(string) Release { return ReleaseNone }, Held: func(id string) bool { return id == held }}
	_ = m.SetLayout(ctx, Layout{"debian": {"left"}, "ubuntu": {"right"}})
	for _, id := range []string{"debian", "ubuntu"} {
		if err := m.Prepare(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := m.Show(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	held = "debian"
	m.Unlock(ctx)
	if status(m, "debian") != StatePaused || status(m, "ubuntu") != StateRunning {
		t.Fatalf("debian %s, ubuntu %s", status(m, "debian"), status(m, "ubuntu"))
	}
	if m.Withdraw(ctx, []string{"debian"}) || !m.Withdraw(ctx, []string{"debian", "ubuntu"}) {
		t.Fatal("what was shown is told wrong")
	}
	if _, shown := m.Shown(); shown {
		t.Fatal("still on a screen")
	}
}
