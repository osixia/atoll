package desktop

import (
	"maps"
	"slices"
	"testing"

	"github.com/osixia/atoll/ui/internal/bar"
)

func TestAssignScreen(t *testing.T) {
	for _, c := range []struct {
		name   string
		id     string
		single bool
		shown  map[string][]string
		want   map[string][]string
	}{
		{"hidden takes the screen alone", "ubuntu", false, map[string][]string{"debian": {"eDP-1", "HDMI-A-1"}},
			map[string][]string{"ubuntu": {"eDP-1"}, "debian": {"HDMI-A-1"}}},
		{"shown adds the screen", "ubuntu", false, map[string][]string{"ubuntu": {"HDMI-A-1"}, "debian": {"eDP-1"}},
			map[string][]string{"ubuntu": {"HDMI-A-1", "eDP-1"}}},
		{"shown on one screen only moves", "ubuntu", true, map[string][]string{"ubuntu": {"HDMI-A-1"}, "debian": {"eDP-1"}},
			map[string][]string{"ubuntu": {"eDP-1"}}},
		{"shown there changes nothing", "debian", false, map[string][]string{"debian": {"eDP-1", "HDMI-A-1"}},
			map[string][]string{}},
		{"shown there on one screen only changes nothing", "debian", true, map[string][]string{"debian": {"eDP-1"}},
			map[string][]string{}},
		{"the last screen of another stays: it is covered", "ubuntu", false, map[string][]string{"debian": {"eDP-1"}},
			map[string][]string{"ubuntu": {"eDP-1"}}},
		{"none shown", "ubuntu", false, map[string][]string{}, map[string][]string{"ubuntu": {"eDP-1"}}},
	} {
		got := assignScreen(c.id, "eDP-1", c.single, c.shown)
		if !maps.EqualFunc(got, c.want, slices.Equal) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// « Afficher ici seulement » (useEnvironmentHereOnly): moved from its other
// screens to that of the view alone.
func TestAssignScreensHereOnly(t *testing.T) {
	for _, c := range []struct {
		name  string
		shown map[string][]string
		want  map[string][]string
	}{
		{"moved from another screen, the last screen of the other stays: it is covered",
			map[string][]string{"ubuntu": {"HDMI-A-1"}, "debian": {"eDP-1"}},
			map[string][]string{"ubuntu": {"eDP-1"}}},
		{"moved from several screens, the other leaves this one and keeps the rest",
			map[string][]string{"ubuntu": {"HDMI-A-1", "DP-1"}, "debian": {"eDP-1", "DP-2"}},
			map[string][]string{"ubuntu": {"eDP-1"}, "debian": {"DP-2"}}},
	} {
		got := assignScreens("ubuntu", []string{"eDP-1"}, c.shown)
		if !maps.EqualFunc(got, c.want, slices.Equal) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPlaceLost(t *testing.T) {
	all := []string{"eDP-1", "HDMI-A-1", "DP-1"}
	for _, c := range []struct {
		name   string
		layout map[string][]string
		lost   []string
		shown  []string
		want   map[string][]string
		aside  []string
	}{
		{"a free screen is taken", map[string][]string{"debian": {"eDP-1"}, "internet": all}, []string{"internet"}, []string{"debian", "internet"},
			map[string][]string{"debian": {"eDP-1"}, "internet": {"HDMI-A-1"}}, nil},
		{"without a free screen, put aside", map[string][]string{"debian": {"eDP-1", "HDMI-A-1", "DP-1"}, "internet": all}, []string{"internet"}, []string{"debian", "internet"},
			map[string][]string{"debian": all, "internet": nil}, []string{"internet"}},
		{"two lost take a screen each", map[string][]string{"debian": {"eDP-1"}, "ubuntu": all, "internet": all}, []string{"ubuntu", "internet"}, []string{"debian", "ubuntu", "internet"},
			map[string][]string{"debian": {"eDP-1"}, "ubuntu": {"HDMI-A-1"}, "internet": {"DP-1"}}, nil},
		{"lost but not shown keeps every screen", map[string][]string{"debian": {"eDP-1"}, "internet": all}, []string{"internet"}, []string{"debian"},
			map[string][]string{"debian": {"eDP-1"}, "internet": all}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := maps.Clone(c.layout)
			aside := placeLost(l, all, c.lost, c.shown)
			if !maps.EqualFunc(map[string][]string(l), c.want, slices.Equal) {
				t.Errorf("layout %v, want %v", l, c.want)
			}
			if !slices.Equal(aside, c.aside) {
				t.Errorf("aside %v, want %v", aside, c.aside)
			}
		})
	}
}

func TestLayoutLost(t *testing.T) {
	screens := []bar.Screen{{Name: "eDP-1", Primary: true}, {Name: "HDMI-A-1", X: 1920}}
	chosen := map[string][]string{"debian": {"eDP-1"}, "internet": {"DP-1"}}
	l, lost := layout(screens, chosen, nil)
	if !slices.Equal(lost, []string{"internet"}) {
		t.Errorf("lost %v, want internet: its only screen is unplugged", lost)
	}
	if !slices.Equal(l["debian"], []string{"eDP-1"}) || !slices.Equal(l["internet"], []string{"eDP-1", "HDMI-A-1"}) {
		t.Errorf("layout %v", l)
	}
	if slices.Contains(lost, "ubuntu") {
		t.Error("ubuntu, without screens chosen, is not lost")
	}
}

// Shown on every screen: that of the view first, as many as its VM shows;
// the others keep the screens left, or stay as they are on their last one.
func TestAllScreens(t *testing.T) {
	screens := []bar.Screen{{Name: "A", Primary: true}, {Name: "B"}, {Name: "C"}}
	if got := allScreens(screens, "B", 0); !slices.Equal(got, []string{"B", "A", "C"}) {
		t.Fatalf("all: %v", got)
	}
	if got := allScreens(screens, "C", 2); !slices.Equal(got, []string{"C", "A"}) {
		t.Fatalf("limited: %v", got)
	}
	if got := allScreens(screens, "gone", 0); !slices.Equal(got, []string{"A", "B", "C"}) {
		t.Fatalf("unknown first: %v", got)
	}
	changes := assignScreens("debian", []string{"A", "B"}, map[string][]string{
		"debian": {"A"}, "ubuntu": {"B", "C"}, "windows": {"A"},
	})
	want := map[string][]string{"debian": {"A", "B"}, "ubuntu": {"C"}}
	if len(changes) != len(want) || !slices.Equal(changes["debian"], want["debian"]) || !slices.Equal(changes["ubuntu"], want["ubuntu"]) {
		t.Fatalf("changes: %v", changes)
	}
}
