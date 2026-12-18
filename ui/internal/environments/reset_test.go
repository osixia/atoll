package environments

import (
	"context"
	"errors"
	"testing"

	"github.com/osixia/atoll/ui/internal/islets"
)

func TestSimulatedResetDiscardsOnlyThisIsletsBackups(t *testing.T) {
	ctx := t.Context()
	engine := &Simulated{}
	for _, id := range []string{"islet-1", "islet-2"} {
		if err := engine.SaveBackup(ctx, id, "Travail"); err != nil {
			t.Fatal(err)
		}
		if err := engine.SaveAutomaticBackup(ctx, id, 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := engine.ResetIslet(ctx, "islet-1", "reference"); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]int{"islet-1": 0, "islet-2": 2} {
		list, err := engine.Backups(ctx, id)
		if err != nil || len(list.Points) != want {
			t.Fatalf("%s: got %d backups, want %d, err %v", id, len(list.Points), want, err)
		}
	}
}

type resetProbe struct {
	Simulated
	calls            int
	entered, release chan struct{}
}

func (p *resetProbe) ResetIslet(_ context.Context, _, _ string) error {
	p.calls++
	if p.entered != nil {
		close(p.entered)
		<-p.release
	}
	return errors.New("injected failure")
}

func TestResetClosesInstalledIsletAndKeepsOperationLock(t *testing.T) {
	catalog.RLock()
	previous := catalog.imported
	catalog.RUnlock()
	t.Cleanup(func() { catalog.Lock(); catalog.imported = previous; catalog.Unlock() })
	SetImported([]islets.Record{{ID: "islet-1", Name: "Travail", Backups: true}})
	ctx := context.Background()
	p := &resetProbe{}
	m := &Manager{Engine: p}
	for _, id := range []string{"unknown", "debian"} {
		if err := m.ResetIslet(ctx, id, "reference"); err == nil {
			t.Fatalf("reset accepted for %s", id)
		}
	}
	if p.calls != 0 {
		t.Fatal("a rejected reset wrote storage")
	}
	for _, state := range []State{StateRunning, StatePaused, StateSaved} {
		if err := p.set("islet-1", state); err != nil {
			t.Fatal(err)
		}
		if err := m.ResetIslet(ctx, "islet-1", "reference"); err == nil {
			t.Fatal("injected reset error lost")
		}
		if current, _ := p.State(ctx, "islet-1"); current != StateOff {
			t.Fatal("reset did not close the islet")
		}
	}
	if p.calls != 3 {
		t.Fatal("reset did not run after clean shutdown")
	}
	if err := p.set("islet-1", StateOff); err != nil {
		t.Fatal(err)
	}
	p.entered, p.release = make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- m.ResetIslet(ctx, "islet-1", "reference") }()
	<-p.entered
	if end, err := m.Begin("islet-1", OperationOpening, nil); err == nil {
		end()
		t.Error("could open while resetting")
	}
	close(p.release)
	if err := <-done; err == nil {
		t.Fatal("reset error lost")
	}
	if _, _, ok := m.Operation("islet-1"); ok {
		t.Fatal("reset operation lock leaked")
	}
}

func TestDestructiveChangeRequiresObservedCleanShutdown(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []Operation{OperationResetting, OperationRemoving} {
		for _, probe := range []*backupProbe{{stopError: ErrNotClosed}, {ignoreStop: true}, {}} {
			_ = probe.Start(ctx, "debian")
			manager := &Manager{Engine: probe}
			changed := false
			err := manager.StopThenChange(ctx, "debian", kind, func() error {
				changed = true
				if state, _ := probe.State(ctx, "debian"); state != StateOff {
					t.Fatal("changed a disk without verified shutdown")
				}
				if end, err := manager.Begin("debian", OperationOpening, nil); err == nil {
					end()
					t.Fatal("opening allowed during disk change")
				}
				return nil
			})
			shouldChange := probe.stopError == nil && !probe.ignoreStop
			if changed != shouldChange || (err == nil) != shouldChange {
				t.Fatalf("%s: mutation=%v error=%v", kind, changed, err)
			}
			if _, _, busy := manager.Operation("debian"); busy {
				t.Fatal("operation lock leaked")
			}
			if !shouldChange {
				if state, _ := probe.State(ctx, "debian"); state != StateRunning {
					t.Fatal("failed shutdown forced the islet off")
				}
			}
		}
	}
}

type completionResetProbe struct {
	Simulated
	fail bool
}

func (p *completionResetProbe) ResetIslet(context.Context, string, string) error {
	if p.fail {
		return errors.New("disk failure")
	}
	return nil
}

func TestResetCompletionOnlyFollowsSuccessUnderOperationLock(t *testing.T) {
	catalog.RLock()
	previous := catalog.imported
	catalog.RUnlock()
	t.Cleanup(func() { catalog.Lock(); catalog.imported = previous; catalog.Unlock() })
	SetImported([]islets.Record{{ID: "islet-1", Name: "Travail", Backups: true}})
	engine := &completionResetProbe{fail: true}
	m := &Manager{Engine: engine}
	if err := engine.set("islet-1", StateOff); err != nil {
		t.Fatal(err)
	}
	calls := 0
	completed := func() error {
		calls++
		if end, err := m.Begin("islet-1", OperationOpening, nil); err == nil {
			end()
			t.Error("operation lock released before completion")
		}
		return nil
	}
	if err := m.ResetIslet(context.Background(), "islet-1", "reference", completed); err == nil || calls != 0 {
		t.Fatal("failed reset was acknowledged", calls, err)
	}
	engine.fail = false
	if err := m.ResetIslet(context.Background(), "islet-1", "reference", completed); err != nil || calls != 1 {
		t.Fatal("successful reset not acknowledged", calls, err)
	}
}

// killProbe records whether the islet was cut or closed cleanly, and can
// refuse the cut or leave the islet on after it.
type killProbe struct {
	Simulated
	stopped, killed bool
	killError       error
	ignoreKill      bool
}

func (p *killProbe) Stop(ctx context.Context, id string) error {
	p.stopped = true
	return p.Simulated.Stop(ctx, id)
}
func (p *killProbe) Kill(ctx context.Context, id string) error {
	p.killed = true
	if p.killError != nil {
		return p.killError
	}
	if p.ignoreKill {
		return nil
	}
	return p.Simulated.Kill(ctx, id)
}

// A removal cuts an open or paused islet at once, never waiting for a clean
// close, and still changes nothing until the islet is seen off.
func TestRemovalCutsTheIsletThenWaitsUntilOff(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name        string
		paused      bool
		probe       *killProbe
		shouldClear bool
	}{
		{"running", false, &killProbe{}, true},
		{"paused", true, &killProbe{}, true},
		{"cut refused", false, &killProbe{killError: ErrNotClosed}, false},
		{"still on", false, &killProbe{ignoreKill: true}, false},
	} {
		_ = c.probe.Start(ctx, "debian")
		if c.paused {
			_ = c.probe.Pause(ctx, "debian")
		}
		manager := &Manager{Engine: c.probe}
		changed := false
		err := manager.KillThenChange(ctx, "debian", OperationRemoving, func() error {
			changed = true
			if state, _ := c.probe.State(ctx, "debian"); state != StateOff {
				t.Fatalf("%s: changed before the islet was off", c.name)
			}
			return nil
		})
		if changed != c.shouldClear || (err == nil) != c.shouldClear {
			t.Fatalf("%s: change=%v error=%v", c.name, changed, err)
		}
		if !c.probe.killed || c.probe.stopped {
			t.Fatalf("%s: killed=%v stopped=%v", c.name, c.probe.killed, c.probe.stopped)
		}
		if _, _, busy := manager.Operation("debian"); busy {
			t.Fatalf("%s: operation lock leaked", c.name)
		}
	}
}
