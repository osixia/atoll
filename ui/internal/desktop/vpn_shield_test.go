package desktop

import (
	"slices"
	"testing"

	"github.com/osixia/atoll/ui/internal/settings"
)

func TestPrivateShieldWorstActiveConnection(t *testing.T) {
	used := []settings.Use{{Environment: "debian", On: true}}
	verified := settings.Tunnel{Link: settings.LinkOn, Probed: true, Probe: "reachable", Uses: used}
	warning := settings.Tunnel{Link: settings.LinkOn, Probed: true, Probe: "unreachable", Uses: used}
	failed := settings.Tunnel{Link: settings.LinkFailed, Uses: []settings.Use{{Environment: "debian", Required: true}}}
	for _, test := range []struct {
		name    string
		tunnels []settings.Tunnel
		want    string
	}{
		{"none", nil, ""},
		{"verified", []settings.Tunnel{verified}, "verified"},
		{"warning beats verified", []settings.Tunnel{verified, warning}, "warning"},
		{"required failure beats warning", []settings.Tunnel{verified, warning, failed}, "failed"},
		{"disabled failure ignored", []settings.Tunnel{verified, {Link: settings.LinkFailed}}, "verified"},
		{"another islet ignored", []settings.Tunnel{{Link: settings.LinkFailed, Uses: []settings.Use{{Environment: "ubuntu", On: true}}}}, ""},
		{"pending verification", []settings.Tunnel{{Link: settings.LinkOn, Probed: true, Uses: used}}, "on"},
	} {
		t.Run(test.name, func(t *testing.T) {
			for range 2 {
				if got := privateShieldFor(test.tunnels, "debian"); got != test.want {
					t.Fatalf("got %q, want %q", got, test.want)
				}
				slices.Reverse(test.tunnels)
			}
		})
	}
}
