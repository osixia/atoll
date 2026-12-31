package desktop

import (
	"testing"

	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The settings of an islet are a page; nothing else takes the suffix.
func TestKnownPanel(t *testing.T) {
	for panel, want := range map[string]bool{"windows/resources": true, "windows/backups": true, "home/backups": false, "home/resources": false, "nope/resources": false, "home": true, "sharing": true, "sharing/settings": false, "windows": true, "windows/settings": true, "debian": false, "home/settings": false, "settings/settings": false, "nope": false, "nope/settings": false, "/settings": false} {
		if knownPanel(panel) != want {
			t.Errorf("%q: %t", panel, !want)
		}
	}
}

func TestIsletPagesResolveSameVeilIdentity(t *testing.T) {
	for _, panel := range []string{"windows", "windows/settings", "windows/backups", "windows/resources"} {
		if got := panelIsletID(panel); got != "windows" {
			t.Errorf("veil identity for %q = %q, want windows", panel, got)
		}
	}
	if knownPanel("windows/settings/resources") {
		t.Fatal("nested page suffixes accepted")
	}
}

// A question darkens the strip above the full interface, never while it is
// hidden or compact.
func TestQuestionOverTheFullInterface(t *testing.T) {
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences = preferences.Load("")
	api := &API{app: a}
	api.ShowQuestion(true)
	for _, c := range []struct {
		visible bool
		view    View
		want    bool
	}{{true, ViewFull, true}, {true, ViewMini, false}, {false, ViewFull, false}} {
		a.mu.Lock()
		a.visible, a.view = c.visible, c.view
		a.mu.Unlock()
		if got := a.barState().Asking; got != c.want {
			t.Fatalf("%+v: %v", c, got)
		}
	}
	a.mu.Lock()
	a.visible, a.view = true, ViewFull
	a.mu.Unlock()
	api.ShowQuestion(false)
	if a.barState().Asking {
		t.Fatal("still darkened once answered")
	}
}
