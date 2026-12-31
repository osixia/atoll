package environments

import (
	"errors"
	"testing"

	"github.com/osixia/atoll/ui/internal/islets"
)

func TestBackgroundUpdateNeverClosesReopenedIslet(t *testing.T) {
	ctx := t.Context()
	engine := &Simulated{}
	manager := &Manager{Engine: engine}
	for _, state := range []State{StateRunning, StatePaused, StateSaved, StateUnknown, StateAbsent} {
		if err := engine.set("debian", state); err != nil {
			t.Fatal(err)
		}
		if _, err := manager.BeginStoppedUpdate(ctx, "debian"); !errors.Is(err, ErrIsletReopened) {
			t.Fatalf("update while %s: %v", state, err)
		}
		if got, _ := engine.State(ctx, "debian"); got != state {
			t.Fatalf("background update changed %s to %s", state, got)
		}
		if _, _, busy := manager.Operation("debian"); busy {
			t.Fatal("update lock not released")
		}
	}
	if err := engine.set("debian", StateOff); err != nil {
		t.Fatal(err)
	}
	end, err := manager.BeginStoppedUpdate(ctx, "debian")
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	if release, err := manager.Begin("debian", OperationOpening, nil); err == nil {
		release()
		t.Fatal("opening during the update")
	}
}

func TestListFollowsWhatIsThere(t *testing.T) {
	t.Cleanup(func() {
		catalog.Lock()
		defer catalog.Unlock()
		catalog.imported = nil
	})
	SetImported([]islets.Record{{ID: "islet-1", Name: "Travail", Backups: true, Ephemeral: true}, {ID: "islet-2", Name: "Bureau", System: "windows"}})
	list := List()
	if len(list) != len(builtin)+2 || list[0].ID != builtin[0].ID || list[len(list)-2].ID != "islet-1" {
		t.Fatalf("%+v", list)
	}
	// Their colour and icon are never their image's: the violet of Osixia
	// and the icon of their system.
	if e := list[len(list)-2]; !e.Imported || e.Color != "#0891b2" || e.Icon != "terminal" || e.Backupable {
		t.Fatalf("%+v", e)
	}
	if e := list[len(list)-1]; e.Color != "#0891b2" || e.Icon != "grid-2x2" {
		t.Fatalf("%+v", e)
	}
	if e, ok := Find("islet-1"); !ok || e.Name != "Travail" {
		t.Fatalf("%+v, %v", e, ok)
	}
	SetImported(nil)
	if _, ok := Find("islet-1"); ok {
		t.Fatal("islet still there")
	}
}

// The publisher of an islet is told only once its file is verified.
func TestPublisherOnlyWhenVerified(t *testing.T) {
	r := islets.Record{ID: "islet-00000001", Name: "Travail", Publisher: "exemple"}
	if got := FromRecord(r).Publisher; got != "" {
		t.Fatalf("unverified: %q", got)
	}
	r.Verified = true
	if got := FromRecord(r).Publisher; got != "exemple" {
		t.Fatalf("verified: %q", got)
	}
}
