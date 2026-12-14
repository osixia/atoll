package environments

import (
	"testing"

	"github.com/osixia/atoll/ui/internal/islets"
)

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
