package desktop

import (
	"testing"

	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The badge of the bars: only what runs less protected than chosen, never
// a protection the person chose basic.
func TestReducedProtection(t *testing.T) {
	usbVM := agentclient.Holding{Function: "usb", Holder: "vm"}
	basic := agentclient.Holding{Function: "network", Holder: "computer"}
	for _, c := range []struct {
		name     string
		devices  []settings.Device
		holdings []agentclient.Holding
		want     bool
	}{
		{"nothing", nil, []agentclient.Holding{usbVM, basic}, false},
		{"lent", []settings.Device{{Connected: true, Lend: "lent"}}, nil, true},
		{"waiting", []settings.Device{{Connected: true, Lend: "waiting"}}, nil, false},
		{"lent and gone", []settings.Device{{Lend: "lent"}}, nil, false},
		{"sockets kept", nil, []agentclient.Holding{{Function: "usb", Holder: "vm", UnprotectedKinds: []string{"storage"}}}, true},
		{"fallen", nil, []agentclient.Holding{{Function: "network", Holder: "computer", Fallen: true}}, true},
	} {
		if got := reducedProtection(c.devices, c.holdings); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
