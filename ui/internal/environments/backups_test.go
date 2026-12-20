package environments

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/backups"
)

type backupProbe struct {
	Simulated
	stopError        error
	ignoreStop       bool
	saved            bool
	entered, release chan struct{}
}

func (p *backupProbe) Stop(ctx context.Context, id string) error {
	if p.stopError != nil {
		return p.stopError
	}
	if p.ignoreStop {
		return nil
	}
	return p.Simulated.Stop(ctx, id)
}
func (p *backupProbe) SaveBackup(ctx context.Context, id, label string) error {
	p.saved = true
	if p.entered != nil {
		close(p.entered)
		<-p.release
	}
	return p.Simulated.SaveBackup(ctx, id, label)
}

type deniedBackupProbe struct{ backupProbe }

func (p *deniedBackupProbe) Backups(ctx context.Context, id string) (BackupList, error) {
	list, err := p.Simulated.Backups(ctx, id)
	list.canSaveRestore = false
	return list, err
}

func TestBackupDeniedBeforeStop(t *testing.T) {
	ctx := context.Background()
	p := &deniedBackupProbe{}
	m := &Manager{Engine: p}
	const id = "debian"
	if err := p.Simulated.SaveBackup(ctx, id, "A"); err != nil {
		t.Fatal(err)
	}
	list, err := m.Backups(ctx, id)
	if err != nil || len(list.Points) != 1 {
		t.Fatalf("listing existing point: %v, %v", list, err)
	}
	point := list.Points[0].ID
	if err := p.Start(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := m.SaveBackup(ctx, id, "B"); err == nil || p.saved {
		t.Fatal("save accepted without permission")
	}
	if err := m.RestoreBackup(ctx, id, point); err == nil {
		t.Fatal("restore accepted without permission")
	}
	if state, err := p.State(ctx, id); err != nil || state != StateRunning {
		t.Fatalf("denied change interrupted the islet: %v, %v", state, err)
	}
	if err := m.DeleteBackup(ctx, id, point); err != nil {
		t.Fatal(err)
	}
}

func TestBackupCapabilityAndPreflight(t *testing.T) {
	ctx := context.Background()
	p := &backupProbe{}
	m := &Manager{Engine: p}
	for _, id := range []string{"internet", "unknown"} {
		_ = p.Start(ctx, id)
		if err := m.SaveBackup(ctx, id, "A"); err == nil {
			t.Fatalf("backup accepted for %s", id)
		}
		if p.saved {
			t.Fatal("storage was changed")
		}
		if got, _ := p.State(ctx, id); got != StateRunning {
			t.Fatal("unavailable backup stopped the environment")
		}
	}
	_ = p.Start(ctx, "debian")
	if err := m.RestoreBackup(ctx, "debian", "missing"); err == nil {
		t.Fatal("unknown point restored")
	}
	if got, _ := p.State(ctx, "debian"); got != StateRunning {
		t.Fatal("bad restore request stopped the environment")
	}
	if err := m.SaveBackup(ctx, "debian", strings.Repeat("a", 81)); err == nil {
		t.Fatal("invalid label accepted")
	}
}

func TestBackupNeverForcesStop(t *testing.T) {
	for _, p := range []*backupProbe{{stopError: ErrNotClosed}, {ignoreStop: true}} {
		ctx := context.Background()
		_ = p.Start(ctx, "debian")
		m := &Manager{Engine: p}
		if err := m.SaveBackup(ctx, "debian", "A"); err == nil {
			t.Fatal("backup accepted while running")
		}
		if p.saved {
			t.Fatal("wrote a running disk")
		}
		if got, _ := p.State(ctx, "debian"); got != StateRunning {
			t.Fatal("failed shutdown was forced")
		}
		if op, _, ok := m.Operation("debian"); ok {
			t.Fatalf("operation %s never released", op)
		}
	}
}

func TestBackupLocksOpeningAndStaysClosed(t *testing.T) {
	ctx := context.Background()
	p := &backupProbe{entered: make(chan struct{}), release: make(chan struct{})}
	m := &Manager{Engine: p}
	_ = p.Start(ctx, "debian")
	done := make(chan error, 1)
	go func() { done <- m.SaveBackup(ctx, "debian", "A") }()
	<-p.entered
	if _, err := m.Begin("debian", OperationOpening, nil); err == nil {
		t.Fatal("could open while disk was being saved")
	}
	if kind, _, ok := m.Operation("debian"); !ok || kind != OperationSaving {
		t.Fatalf("operation %s, %t", kind, ok)
	}
	close(p.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, _ := p.State(ctx, "debian"); got != StateOff {
		t.Fatal("backup reopened the environment")
	}
	list, err := m.Backups(ctx, "debian")
	if err != nil || len(list.Points) != 1 || !list.Simulated {
		t.Fatalf("list %+v, %v", list, err)
	}
	if err := m.RestoreBackup(ctx, "debian", list.Points[0].ID); err != nil {
		t.Fatal(err)
	}
	list, _ = m.Backups(ctx, "debian")
	if len(list.Points) != 2 || list.Points[0].Name != "Avant restauration" {
		t.Fatal("restore did not preserve the current state")
	}
	if err := m.DeleteBackup(ctx, "debian", list.Points[1].ID); err != nil {
		t.Fatal(err)
	}
}

func TestDisposableEnvironmentHasNoBackups(t *testing.T) {
	s := &Simulated{}
	m := &Manager{Engine: s}
	// No misleading capability for a VM made disposable in the catalog.
	list, err := m.Backups(context.Background(), "internet")
	if err != nil || list.Available || len(list.Points) != 0 {
		t.Fatal("disposable environment exposed backups")
	}
	if _, err := backups.Label("bad\nlabel"); err == nil {
		t.Fatal("multiline label accepted")
	}
}

func TestScreenPlaces(t *testing.T) {
	places := map[string]int{"DP-1": 0, "HDMI-1": 1920}
	// The primary screen, on the right, comes first.
	if got := screenPlaces([]string{"HDMI-1", "DP-1"}, places); got != "1920,0" {
		t.Fatalf("places %q", got)
	}
	if got := screenPlaces([]string{"HDMI-1", "gone"}, places); got != "" {
		t.Fatalf("a screen unknown gave places %q", got)
	}
}

// An islet just closed saves itself at most once a day, keeping its latest
// automatic points; one still on is left as it is.
func TestAutomaticBackupOnceADay(t *testing.T) {
	s := &Simulated{}
	m := &Manager{Engine: s}
	ctx := context.Background()
	if made, err := m.AutomaticBackup(ctx, "debian", 2, 24*time.Hour); err != nil || !made {
		t.Fatalf("first automatic backup: %t, %v", made, err)
	}
	if made, err := m.AutomaticBackup(ctx, "debian", 2, 24*time.Hour); err != nil || made {
		t.Fatalf("a second one the same day: %t, %v", made, err)
	}
	if made, _ := m.AutomaticBackup(ctx, "internet", 2, 24*time.Hour); made {
		t.Fatal("a disposable islet saved itself")
	}
	if err := s.Start(ctx, "ubuntu"); err != nil {
		t.Fatal(err)
	}
	if made, err := m.AutomaticBackup(ctx, "ubuntu", 2, 24*time.Hour); err != nil || made {
		t.Fatalf("an islet still on saved itself: %t, %v", made, err)
	}
	list, _ := m.Backups(ctx, "debian")
	if len(list.Points) != 1 || !list.Points[0].Automatic {
		t.Fatalf("points %+v", list.Points)
	}
}

// A failed opening is said until the islet opens or is restored.
func TestOpenFailedUntilRestored(t *testing.T) {
	m := &Manager{Engine: &Simulated{}}
	m.setFailed("debian", true)
	failed := func() bool {
		for _, s := range m.Statuses() {
			if s.ID == "debian" {
				return s.OpenFailed
			}
		}
		return false
	}
	if !failed() {
		t.Fatal("the failed opening is not said")
	}
	ctx := context.Background()
	if err := m.SaveBackup(ctx, "debian", "A"); err != nil {
		t.Fatal(err)
	}
	list, _ := m.Backups(ctx, "debian")
	if err := m.RestoreBackup(ctx, "debian", list.Points[0].ID); err != nil || failed() {
		t.Fatalf("restored, still failed: %v", err)
	}
}

func TestAutomaticBackupInterval(t *testing.T) {
	s := &Simulated{backups: map[string][]backups.Point{"debian": {{Created: time.Now().Add(-4 * time.Hour).UnixMilli(), Automatic: true}}}}
	m := &Manager{Engine: s}
	for _, hours := range []int{6, 3} {
		if made, err := m.AutomaticBackup(context.Background(), "debian", 2, time.Duration(hours)*time.Hour); err != nil || made != (hours == 3) {
			t.Fatalf("%dh: made %v, error %v", hours, made, err)
		}
	}
}
