package desktop

import "testing"

// The settings of an islet are a page; nothing else takes the suffix.
func TestKnownPanel(t *testing.T) {
	for panel, want := range map[string]bool{"windows/resources": true, "home/resources": false, "nope/resources": false, "home": true, "sharing": true, "sharing/settings": false, "windows": true, "windows/settings": true, "debian": false, "home/settings": false, "settings/settings": false, "nope": false, "nope/settings": false, "/settings": false} {
		if knownPanel(panel) != want {
			t.Errorf("%q: %t", panel, !want)
		}
	}
}

func TestIsletPagesResolveSameVeilIdentity(t *testing.T) {
	for _, panel := range []string{"windows", "windows/settings", "windows/resources"} {
		if got := panelIsletID(panel); got != "windows" {
			t.Errorf("veil identity for %q = %q, want windows", panel, got)
		}
	}
	if knownPanel("windows/settings/resources") {
		t.Fatal("nested page suffixes accepted")
	}
}
