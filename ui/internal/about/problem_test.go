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
	silent := []Islet{{ID: "islet-1", Name: "Travail"}, {ID: "islet-2", Name: "Maison"}}
	device := []IsletDevice{{Islet: silent[0], Device: "Clé"}}
	for _, c := range []struct {
		name  string
		in    Input
		kind  string
		id    string
		grave bool
	}{
		{"agent", with(fine, Component{ID: "osixia-atoll-agent", State: "unavailable"}, Component{ID: "usbvm", State: "unavailable"}), "broken", "osixia-atoll-agent", true},
		{"blocked before what follows from it", with(Input{Airplane: true}, Component{ID: "fwvm", State: "unavailable", Fingerprint: "ab"}, Component{ID: "modules", State: "failed"}, Component{ID: "libvirt", State: "failed"}), "blocked", "", true},
		{"agent before blocked", with(fine, Component{ID: "libvirt", State: "failed"}, Component{ID: "osixia-atoll-agent", State: "unavailable"}), "broken", "osixia-atoll-agent", true},
		{"modules not locked", with(fine, Component{ID: "modules", State: "failed"}, Component{ID: "islets", State: "failed"}), "modules", "", true},
		{"AppArmor off", with(fine, Component{ID: "apparmor", State: "failed"}, Component{ID: "islets", State: "failed"}), "apparmor", "", true},
		{"journal in failure", with(fine, Component{ID: "journal", State: "failed"}), "journal", "", true},
		{"a sector refused before the journal", with(fine, Component{ID: "journal", State: "failed"}, Component{ID: "disk", State: "failed"}), "disk", "", true},
		{"back to the version before", with(fine, Component{ID: "state", State: "failed"}), "returned", "", true},
		{"little room before the return", Input{Online: true, Storage: Storage{Level: "low"}, Components: []Component{{ID: "state", State: "failed"}}}, "storage-low", "", true},
		{"the journal before the return", with(fine, Component{ID: "state", State: "failed"}, Component{ID: "journal", State: "failed"}), "journal", "", true},
		{"islets before the journal", with(fine, Component{ID: "journal", State: "failed"}, Component{ID: "islets", State: "failed"}), "islets", "", true},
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
		{"settings of the network unread", Input{Airplane: true, SettingsUnread: true, Silent: silent}, "network-unread", "", true},
		{"tunnels before the settings unread", Input{Online: true, TunnelsFailed: true, SettingsUnread: true}, "tunnels", "", true},
		{"firewall before the settings unread", with(Input{SettingsUnread: true}, Component{ID: "fwvm", State: "failed", Fingerprint: "ab"}), "broken", "fwvm", true},
		// A mere state is no anomaly, and never hides a grave one.
		{"airplane", Input{Airplane: true}, "airplane", "", false},
		{"airplane with a private network failing", Input{Airplane: true, TunnelsFailed: true}, "airplane", "", false},
		{"USB down in airplane mode", with(Input{Airplane: true}, Component{ID: "usbvm", State: "unavailable", Fingerprint: "ab"}), "broken", "usbvm", true},
		{"firewall down in airplane mode", with(Input{Airplane: true}, Component{ID: "fwvm", State: "failed", Fingerprint: "ab"}), "broken", "fwvm", true},
		{"USB down offline", with(Input{}, Component{ID: "usbvm", State: "unavailable", Fingerprint: "ab"}), "broken", "usbvm", true},
		{"sound failed", with(Input{Online: true}, Component{ID: "pipewire", State: "failed"}), "broken", "pipewire", true},
		{"silent islet", Input{Online: true, Silent: silent}, "islet", "islet-1", true},
		{"silent islet in airplane mode", Input{Airplane: true, Silent: silent}, "islet", "islet-1", true},
		{"silent islet offline", Input{Unsupported: true, Silent: silent}, "islet", "islet-1", true},
		{"tunnels before a silent islet", Input{Online: true, TunnelsFailed: true, Silent: silent}, "tunnels", "", true},
		{"every element before a silent islet", with(Input{Online: true, Silent: silent}, Component{ID: "upower", State: "failed"}), "broken", "upower", true},
		{"silent islet before what others lack", Input{Online: true, Silent: silent, Networkless: silent[1:], Devices: device}, "islet", "islet-1", true},
		{"network of an islet before a device", Input{Airplane: true, Networkless: silent[1:], Devices: device}, "islet-network", "islet-2", true},
		{"device of an islet offline", Input{Devices: device}, "islet-device", "islet-1", true},
		{"every element before an islet without network", with(Input{Online: true, Networkless: silent, Devices: device}, Component{ID: "usbvm", State: "failed"}), "broken", "usbvm", true},
		{"almost no room before an islet", Input{Online: true, Silent: silent, Storage: Storage{Level: "full"}}, "storage-full", "", true},
		{"every element before almost no room", with(Input{Online: true, Storage: Storage{Level: "full"}}, Component{ID: "upower", State: "failed"}), "broken", "upower", true},
		{"an islet before little room", Input{Online: true, Devices: device, Storage: Storage{Level: "low", Unreadable: true}}, "islet-device", "islet-1", true},
		{"little room offline", Input{Storage: Storage{Level: "low"}}, "storage-low", "", true},
		{"room unread in airplane mode", Input{Airplane: true, Storage: Storage{Unreadable: true}}, "storage-unread", "", true},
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
	if p := FirstProblem(Input{Devices: device}); p.Name != "Travail" || p.Device != "Clé" {
		t.Errorf("device not named: %+v", p)
	}
}

// Only the elements without events stay as the report found them.
func TestLatched(t *testing.T) {
	got := Latched(Report{CheckedAt: 1, Components: []Component{{ID: "usbvm", State: "unavailable"}, {ID: "pipewire", State: "failed", Version: "1.0"}, {ID: "islets", State: "ready"}}})
	if len(got) != 2 || got[0].ID != "pipewire" || got[0].Version != "" || got[1].ID != "islets" {
		t.Fatal(got)
	}
}
