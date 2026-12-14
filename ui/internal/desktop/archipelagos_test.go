package desktop

import (
	"slices"
	"testing"

	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
)

// The archipelagos given to osixia-atoll-agent: each islet out of the first by its
// archipelago, and those that let others stay open beside them.
func TestArchipelagosGivenToTheAgent(t *testing.T) {
	a := &App{Preferences: preferences.Load("")}
	ids := environments.List()
	if len(ids) < 2 {
		t.Skip("fewer than two environments")
	}
	if err := a.Preferences.SetEnvironmentGroup(ids[1].ID, "2"); err != nil {
		t.Fatal(err)
	}
	if err := a.Preferences.SetGroupRelease("2", string(environments.ReleaseNone)); err != nil {
		t.Fatal(err)
	}
	got := a.archipelagos()
	if got.Islets[ids[1].ID] != "2" || got.Islets[ids[0].ID] != "" || !slices.Contains(got.Open, "2") {
		t.Fatalf("%v", got)
	}
}
