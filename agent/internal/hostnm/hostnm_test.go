package hostnm

import (
	"slices"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/osixia/atoll/agent/internal/netvm"
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

func TestPortalNetwork(t *testing.T) {
	w := Watcher{conn: &dbus.Conn{}}
	for _, status := range []uint32{connectivityPortal, connectivityLimited, connectivityFull} {
		w.set(State{Medium: netvm.WiFi, ssid: "Exemple", connectivity: status})
		if got := w.PortalNetwork(); got != (netvm.PortalNetwork{Medium: netvm.WiFi, SSID: "Exemple", Online: status == connectivityFull}) {
			t.Fatal(got)
		}
	}
	w.conn = nil
	if w.PortalNetwork().Online {
		t.Fatal("stale connectivity after loss of bus")
	}
}

func TestInternetRestored(t *testing.T) {
	var got []bool
	w := Watcher{Changed: func(restored bool) { got = append(got, restored) }}
	w.set(State{Uplink: "portal"})
	w.set(State{Uplink: "online", connectivity: connectivityFull})
	w.set(State{Uplink: "online", connectivity: connectivityFull})
	w.set(State{Uplink: "new address", connectivity: connectivityFull})
	w.set(State{})
	w.set(State{Uplink: "online", connectivity: connectivityFull})
	if !slices.Equal(got, []bool{false, true, false, false, true}) {
		t.Fatalf("Internet restored on changes: %v", got)
	}
}

func TestLocalCatalogConnection(t *testing.T) {
	w := &Watcher{}
	for _, test := range []struct {
		state State
		want  bool
	}{
		{State{}, false},
		{State{Uplink: "portal", connectivity: connectivityPortal}, false},
		{State{Uplink: "local", connectivity: connectivityLimited}, true},
		{State{Uplink: "untested"}, true},
		{State{Uplink: "online", connectivity: connectivityFull}, true},
	} {
		w.set(test.state)
		if w.Connected() != test.want {
			t.Fatalf("unexpected connection for %+v", test.state)
		}
	}
}

// Access point flags of NetworkManager, as the tests give them.
const (
	privacy = 0x1
	psk     = 0x100
	eap     = 0x200
	ccmp    = 0x8
	tkip    = 0x4
	gtkip   = 0x40
)

func TestForbidden(t *testing.T) {
	org := []netvm.OrgWiFi{{SSID: []byte("Bureau"), Security: netvmv1.Security_SECURITY_ENTERPRISE}}
	cases := []struct {
		name            string
		rules           netvm.Rules
		ssid            string
		flags, wpa, rsn uint32
		forbidden       bool
	}{
		{"open, allowed", netvm.Rules{}, "Gare", 0, 0, 0, false},
		{"open, forbidden", netvm.Rules{ForbidOpen: true}, "Gare", 0, 0, 0, true},
		{"WEP, always", netvm.Rules{}, "Vieux", privacy, 0, 0, true},
		{"WPA2 CCMP, weak forbidden", netvm.Rules{ForbidWeak: true}, "Maison", privacy, 0, psk | ccmp, false},
		{"WPA2 TKIP, weak forbidden", netvm.Rules{ForbidWeak: true}, "Maison", privacy, 0, psk | tkip | gtkip, true},
		{"WPA, weak forbidden", netvm.Rules{ForbidWeak: true}, "Maison", privacy, psk | tkip, 0, true},
		{"WPA, weak allowed", netvm.Rules{}, "Maison", privacy, psk | tkip, 0, false},
		{"organisation, same security", netvm.Rules{OrgWiFis: org, OnlyOrg: true}, "Bureau", privacy, 0, eap | ccmp, false},
		{"organisation's name, another security", netvm.Rules{OrgWiFis: org}, "Bureau", privacy, 0, psk | ccmp, true},
		{"only the organisation's, another network", netvm.Rules{OrgWiFis: org, OnlyOrg: true}, "Maison", privacy, 0, psk | ccmp, true},
		{"only the organisation's, none given", netvm.Rules{OnlyOrg: true}, "Maison", privacy, 0, psk | ccmp, true},
	}
	for _, c := range cases {
		if got := Forbidden(c.rules, []byte(c.ssid), c.flags, c.wpa, c.rsn) != ""; got != c.forbidden {
			t.Errorf("%s: forbidden %v, want %v", c.name, got, c.forbidden)
		}
	}
}

// The local network of the islets is that of the cable or the Wi-Fi alone,
// followed at each reading.
func TestLocalAddress(t *testing.T) {
	data := []map[string]dbus.Variant{{"address": dbus.MakeVariant("192.168.1.20"), "prefix": dbus.MakeVariant(uint32(24))}, {"address": dbus.MakeVariant("10.1.2.3"), "prefix": dbus.MakeVariant(uint32(16))}}
	for medium, want := range map[string]string{netvm.Wired: "192.168.1.20/24", netvm.WiFi: "192.168.1.20/24", "": ""} {
		if got := localAddress(medium, data); got != want {
			t.Errorf("%q: %q", medium, got)
		}
	}
	if localAddress(netvm.Wired, nil) != "" {
		t.Error("an address without any")
	}
	changes := 0
	w := Watcher{Changed: func(bool) { changes++ }}
	w.set(State{Uplink: "home", Address: "192.168.1.20/24"})
	w.set(State{Uplink: "home", Address: "192.168.1.20/16"})
	if changes != 2 || w.Address() != "192.168.1.20/16" {
		t.Fatalf("not followed: %d changes, %q", changes, w.Address())
	}
	w.set(State{})
	if w.Address() != "" {
		t.Fatal("kept once disconnected")
	}
}
