package desktop

import (
	"slices"
	"testing"

	"github.com/osixia/atoll/ui/internal/bar"
	"github.com/osixia/atoll/ui/internal/environments"
)

func TestRestorable(t *testing.T) {
	laptop := []bar.Screen{{Name: "eDP-1", Primary: true}}
	docked := []bar.Screen{{Name: "eDP-1", Primary: true}, {Name: "HDMI-A-1"}}
	chosen := map[string][]string{"debian": {"eDP-1"}, "internet": {"HDMI-A-1"}, "ubuntu": {"HDMI-A-1", "eDP-1"}}
	for _, c := range []struct {
		name    string
		shown   []string
		screens []bar.Screen
		want    []string
	}{
		{"same screens: all of them", []string{"debian", "internet"}, docked, []string{"debian", "internet"}},
		{"its screen unplugged: it stays closed", []string{"debian", "internet"}, laptop, []string{"debian"}},
		{"one of its screens left: it opens", []string{"ubuntu"}, laptop, []string{"ubuntu"}},
		{"unknown, no longer in the catalog", []string{"gone", "debian"}, laptop, []string{"debian"}},
	} {
		if got := restorable(c.shown, chosen, c.screens); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if got := restorable([]string{"ubuntu"}, map[string][]string{}, laptop); !slices.Equal(got, []string{"ubuntu"}) {
		t.Errorf("without a choice of screens: got %v, it takes them all", got)
	}
}

// Nothing left shown, the only islet opens; among several, none is chosen.
func TestOnlyIslet(t *testing.T) {
	one := []environments.Environment{{ID: "debian"}}
	two := append(slices.Clone(one), environments.Environment{ID: "internet"})
	for _, c := range []struct {
		name   string
		islets []environments.Environment
		shown  []string
		want   string
	}{
		{"none", nil, nil, ""},
		{"the only one", one, nil, "debian"},
		{"the other shown is gone", one, []string{"gone"}, "debian"},
		{"left shown, its screen unplugged", one, []string{"debian"}, ""},
		{"several", two, nil, ""},
	} {
		if got := onlyIslet(c.islets, c.shown); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// The screens of an islet are kept by the screen itself: the screens of a
// dock come back under other connectors and are found again; two screens
// that give the same key, or none, are kept by their connector.
func TestScreensKeptByTheScreen(t *testing.T) {
	before := []bar.Screen{{Name: "eDP-1", Key: "BOE 0x0BCA", Primary: true}, {Name: "DVI-I-2", Key: "AOC 24B1W1 GMWJ8HA042588"}, {Name: "DVI-I-3", Key: "AOC 24B1W1 GMWJ8HA042601"}}
	refs := screenRefs(before, map[string][]string{"debian": {"DVI-I-2", "DVI-I-3", "eDP-1"}})
	want := []string{"AOC 24B1W1 GMWJ8HA042588", "AOC 24B1W1 GMWJ8HA042601", "BOE 0x0BCA"}
	if !slices.Equal(refs["debian"], want) {
		t.Fatalf("kept %v, want %v", refs["debian"], want)
	}
	after := []bar.Screen{{Name: "eDP-1", Key: "BOE 0x0BCA", Primary: true}, {Name: "DVI-I-5", Key: "AOC 24B1W1 GMWJ8HA042601"}, {Name: "DVI-I-4", Key: "AOC 24B1W1 GMWJ8HA042588"}}
	if got := resolveScreens(after, refs)["debian"]; !slices.Equal(got, []string{"DVI-I-4", "DVI-I-5", "eDP-1"}) {
		t.Fatalf("found again on %v", got)
	}
	// Unplugged: still told from no choice at all.
	laptop := after[:1]
	if l, lost := layout(laptop, resolveScreens(laptop, map[string][]string{"debian": refs["debian"][:2]}), nil); !slices.Contains(lost, "debian") || !slices.Equal(l["debian"], []string{"eDP-1"}) {
		t.Fatalf("screens unplugged: layout %v, lost %v", l["debian"], lost)
	}
	twins := []bar.Screen{{Name: "HDMI-A-1", Key: "Acme 24"}, {Name: "DP-1", Key: "Acme 24"}, {Name: "DP-2"}}
	refs = screenRefs(twins, map[string][]string{"debian": {"DP-1", "DP-2"}})
	if !slices.Equal(refs["debian"], []string{"DP-1", "DP-2"}) {
		t.Fatalf("twins kept as %v", refs["debian"])
	}
	if got := resolveScreens(twins, refs)["debian"]; !slices.Equal(got, []string{"DP-1", "DP-2"}) {
		t.Fatalf("twins found on %v", got)
	}
}

// An islet opened at the start on the screen of the computer, before those
// of the dock, finds its primary screen when they come: those it had are
// not saved again after the screen of the computer (19 novembre 2026).
func TestScreensPluggedInKeepThePrimaryScreen(t *testing.T) {
	docked := []bar.Screen{{Name: "eDP-1", Key: "BOE", Primary: true}, {Name: "DVI-I-4", Key: "AOC 1"}, {Name: "DVI-I-3", Key: "AOC 2"}}
	refs := []string{"AOC 1", "AOC 2", "BOE"}
	if next, changed := extended(refs, docked, []string{"DVI-I-4", "DVI-I-3"}, 0); changed {
		t.Fatalf("its own screens back: saved again as %v", next)
	}
	if l, _ := layout(docked, resolveScreens(docked, map[string][]string{"debian": refs}), nil); !slices.Equal(l["debian"], []string{"DVI-I-4", "DVI-I-3", "eDP-1"}) {
		t.Fatalf("shown on %v, its primary screen first", l["debian"])
	}
	// A screen it never had is added after its own.
	more := append(slices.Clone(docked), bar.Screen{Name: "HDMI-A-1", Key: "Dell"})
	next, changed := extended(refs, more, []string{"HDMI-A-1"}, 0)
	if !changed || !slices.Equal(next, []string{"AOC 1", "AOC 2", "BOE", "Dell"}) {
		t.Fatalf("new screen: %v, %v", next, changed)
	}
	// As many as it may show on.
	if _, changed := extended(refs, more, []string{"HDMI-A-1"}, 3); changed {
		t.Fatal("added beyond its screens")
	}
	// Without a choice, it takes them all already.
	if _, changed := extended(nil, more, []string{"HDMI-A-1"}, 0); changed {
		t.Fatal("a choice made for an islet without one")
	}
}
