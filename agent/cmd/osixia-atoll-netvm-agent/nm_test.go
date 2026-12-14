package main

import (
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

// A network missed by a search stays listed for keepNetworks, as last
// seen, its WPA3 included.
func TestRemember(t *testing.T) {
	m := &manager{}
	maison := &netvmv1.Network{Ssid: []byte("Maison"), Signal: 70, Security: netvmv1.Security_SECURITY_PERSONAL, Wpa3: true}
	gare := &netvmv1.Network{Ssid: []byte("Gare"), Signal: 40, Security: netvmv1.Security_SECURITY_OPEN}
	if got := m.remember([]*netvmv1.Network{maison, gare}, map[string]bool{"Maison": true}); len(got) != 2 {
		t.Fatalf("%v", got)
	}
	wpa3 := map[string]bool{}
	got := m.remember([]*netvmv1.Network{gare}, wpa3)
	if len(got) != 2 || string(got[1].Ssid) != "Maison" || got[1].Signal != 70 || !wpa3["Maison"] {
		t.Fatalf("missed network: %v %v", got, wpa3)
	}
	m.seen["Maison"] = seenNetwork{maison, time.Now().Add(-keepNetworks - time.Second)}
	if got := m.remember([]*netvmv1.Network{gare}, map[string]bool{}); len(got) != 1 {
		t.Fatalf("network kept too long: %v", got)
	}
}

func TestWeak(t *testing.T) {
	for _, c := range []struct {
		name     string
		wpa, rsn uint32
		want     bool
	}{
		{"WPA2 CCMP", 0, pairCCMP | 0x80 | keyPSK, false},
		{"WPA3", 0, pairCCMP | 0x80 | keySAE, false},
		{"WPA2 TKIP", 0, pairTKIP | groupTKIP | keyPSK, true},
		{"WPA2 CCMP, group TKIP", 0, pairCCMP | pairTKIP | groupTKIP | keyPSK, true},
		{"WPA", pairTKIP | groupTKIP | keyPSK, 0, true},
		{"open", 0, 0, false},
	} {
		if got := weak(c.wpa, c.rsn); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestWifiKernelLine(t *testing.T) {
	line, ok := wifiKernelLine("6,812,4100,-;wlan0: Connection to AP lost\n SUBSYSTEM=net\n")
	if !ok || line != "wlan0: Connection to AP lost" {
		t.Fatal(line, ok)
	}
	for _, record := range []string{"", "no separator wlan0", "6,1,1,-;virtio: ready\n SUBSYSTEM=wlan0\n"} {
		if line, ok := wifiKernelLine(record); ok {
			t.Fatal(record, line)
		}
	}
}

// Only the number of a change of wpa_supplicant counts.
func TestDisconnectReason(t *testing.T) {
	body := func(name string, value any) []any {
		return []any{wpaName + ".Interface", map[string]dbus.Variant{name: dbus.MakeVariant(value)}}
	}
	if r, ok := disconnectReason(&dbus.Signal{Body: body("DisconnectReason", int32(-3))}); !ok || r != -3 {
		t.Fatal(r, ok)
	}
	for _, b := range [][]any{nil, {"other"}, {"other", map[string]dbus.Variant{}}, {wpaName + ".Interface", "text"},
		body("State", "completed"), body("DisconnectReason", "text")} {
		if _, ok := disconnectReason(&dbus.Signal{Body: b}); ok {
			t.Fatal(b)
		}
	}
}
