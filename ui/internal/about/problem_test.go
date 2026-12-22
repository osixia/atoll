package about

import "testing"

// The first problem, in the order of the page, and whether it is grave:
// only a grave one is the anomaly of the bars (ARCHITECTURE.md 10.7).
func TestFirstProblem(t *testing.T) {
	fine := Input{Online: true}
	if p := FirstProblem(fine); p != nil || p.Grave() {
		t.Fatalf("all goes well: %v", p)
	}
	with := func(in Input, components ...Component) Input { in.Components = components; return in }
	for _, c := range []struct {
		name  string
		in    Input
		kind  string
		id    string
		grave bool
	}{
		{"agent", with(fine, Component{ID: "osixia-atoll-agent", State: "unavailable"}, Component{ID: "usbvm", State: "unavailable"}), "broken", "osixia-atoll-agent", true},
		{"modules not locked", with(fine, Component{ID: "modules", State: "failed"}, Component{ID: "islets", State: "failed"}), "modules", "", true},
		{"AppArmor off", with(fine, Component{ID: "apparmor", State: "failed"}, Component{ID: "islets", State: "failed"}), "apparmor", "", true},
		{"AppArmor off in airplane mode", with(Input{Airplane: true}, Component{ID: "apparmor", State: "failed"}), "apparmor", "", true},
		{"agent before AppArmor", with(fine, Component{ID: "apparmor", State: "failed"}, Component{ID: "osixia-atoll-agent", State: "unavailable"}), "broken", "osixia-atoll-agent", true},
		{"islets refused", with(fine, Component{ID: "islets", State: "failed"}), "islets", "", true},
		{"firewall without image", with(fine, Component{ID: "fwvm", State: "unavailable"}), "missing", "", true},
		{"firewall down", with(fine, Component{ID: "fwvm", State: "unavailable", Fingerprint: "ab"}), "broken", "fwvm", true},
		{"a VM starting", with(fine, Component{ID: "usbvm", State: "starting", Fingerprint: "ab"}), "", "", false},
		{"USB down", with(fine, Component{ID: "usbvm", State: "unavailable", Fingerprint: "ab"}), "broken", "usbvm", true},
		{"Bluetooth left stopped", with(fine, Component{ID: "btvm", State: "failed"}), "broken", "btvm", true},
		{"sound failed", with(fine, Component{ID: "pipewire", State: "failed"}), "broken", "pipewire", true},
		{"a service off", with(fine, Component{ID: "bluetooth", State: "off"}), "", "", false},
		{"gateway", with(fine, Component{ID: "osixia-atoll-guest-gateway", State: "unavailable"}), "broken", "osixia-atoll-guest-gateway", true},
		{"offline", Input{}, "offline", "", false},
		{"offline with a private network failing", Input{TunnelsFailed: true}, "offline", "", false},
		{"tunnels", Input{Online: true, TunnelsFailed: true}, "tunnels", "", true},
		// A mere state is no anomaly, and never hides a grave one.
		{"airplane", Input{Airplane: true}, "airplane", "", false},
		{"airplane with a private network failing", Input{Airplane: true, TunnelsFailed: true}, "airplane", "", false},
		{"USB down in airplane mode", with(Input{Airplane: true}, Component{ID: "usbvm", State: "unavailable", Fingerprint: "ab"}), "broken", "usbvm", true},
		{"firewall down in airplane mode", with(Input{Airplane: true}, Component{ID: "fwvm", State: "failed", Fingerprint: "ab"}), "broken", "fwvm", true},
		{"USB down offline", with(Input{}, Component{ID: "usbvm", State: "unavailable", Fingerprint: "ab"}), "broken", "usbvm", true},
		{"sound failed", with(Input{Online: true}, Component{ID: "pipewire", State: "failed"}), "broken", "pipewire", true},
		{"unsupported", Input{Online: true, Unsupported: true}, "unsupported", "", false},
		{"Bluetooth down on an unsupported Linux", with(Input{Online: true, Unsupported: true}, Component{ID: "btvm", State: "failed"}), "broken", "btvm", true},
	} {
		p := FirstProblem(c.in)
		kind, id := "", ""
		if p != nil {
			kind, id = p.Kind, p.Component
		}
		if kind != c.kind || id != c.id || p.Grave() != c.grave {
			t.Errorf("%s: %+v", c.name, p)
		}
	}
	if p := FirstProblem(with(fine, Component{ID: "usbvm", State: "unavailable", Fingerprint: "ab"})); p.Name != "Périphériques USB" || p.State != "unavailable" {
		t.Errorf("named from the inventory: %+v", p)
	}
}

// Only the elements without events stay as the report found them.
func TestLatched(t *testing.T) {
	got := Latched(Report{CheckedAt: 1, Components: []Component{{ID: "usbvm", State: "unavailable"}, {ID: "pipewire", State: "failed", Version: "1.0"}, {ID: "islets", State: "ready"}}})
	if len(got) != 2 || got[0].ID != "pipewire" || got[0].Version != "" || got[1].ID != "islets" {
		t.Fatal(got)
	}
}
