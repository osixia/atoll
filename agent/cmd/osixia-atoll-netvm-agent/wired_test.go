package main

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/godbus/dbus/v5"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

// The connection of a card with a fixed address and an account: its card
// alone, before the connection NetworkManager makes, the certificate of the
// server checked as for Wi-Fi.
func TestWiredSettings(t *testing.T) {
	w := &netvmv1.Wired{Mac: "52:54:00:12:34:56",
		Address:    &netvmv1.Static{Address: "192.168.1.20/24", Gateway: "192.168.1.1", Resolvers: []string{"192.168.1.1", "9.9.9.9"}},
		Enterprise: &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP, Identity: "marie", Password: "secret", Domain: "radius.exemple.fr"}}
	s := wiredSettings(w, "")
	if id := value[string](s["connection"], "id"); id != "osixia-atoll-wired-525400123456" || value[int32](s["connection"], "autoconnect-priority") <= 0 {
		t.Fatalf("connection: %v", s["connection"])
	}
	if mac := value[[]byte](s[wiredType], "mac-address"); len(mac) != 6 || mac[5] != 0x56 {
		t.Fatalf("card: %v", mac)
	}
	if value[string](s["ipv4"], "method") != "manual" || value[string](s["ipv4"], "gateway") != "192.168.1.1" {
		t.Fatalf("ipv4: %v", s["ipv4"])
	}
	dns := value[[]uint32](s["ipv4"], "dns")
	var first [4]byte
	binary.NativeEndian.PutUint32(first[:], dns[0])
	if len(dns) != 2 || first != [4]byte{192, 168, 1, 1} {
		t.Fatalf("resolvers: %v", dns)
	}
	if value[string](s["802-1x"], "domain-suffix-match") != "radius.exemple.fr" || value[string](s["802-1x"], "phase2-auth") != "mschapv2" {
		t.Fatalf("802.1X: %v", s["802-1x"])
	}
	if auto := wiredSettings(&netvmv1.Wired{Mac: w.Mac, Enterprise: w.Enterprise}, ""); value[string](auto["ipv4"], "method") != "auto" {
		t.Fatalf("account alone: %v", auto["ipv4"])
	}
}

// The server is always proved: by its private authority alone when the
// policy gives one, by those of the image otherwise, and by its domain.
func TestServerAuthority(t *testing.T) {
	for name, c := range map[string]struct{ authority, want []byte }{
		"private": {[]byte{0x30, 0x03, 1, 2, 3}, []byte{0x30, 0x03, 1, 2, 3}},
		"image":   {nil, []byte("file:///etc/ssl/certs/ca-certificates.crt\x00")},
	} {
		e := &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP, Identity: "marie", Domain: "radius.example.org", Authority: c.authority}
		wifi := settings(&netvmv1.Connection{Id: "111111111111", Ssid: []byte("Bureau"), Security: netvmv1.Security_SECURITY_ENTERPRISE, Enterprise: e}, "", false, "")
		cable := wiredSettings(&netvmv1.Wired{Mac: "52:54:00:12:34:56", Enterprise: e}, "")
		for _, s := range []map[string]map[string]dbus.Variant{wifi, cable} {
			if got := value[[]byte](s["802-1x"], "ca-cert"); !bytes.Equal(got, c.want) || value[string](s["802-1x"], "domain-suffix-match") != "radius.example.org" {
				t.Errorf("%s: %v", name, s["802-1x"])
			}
		}
	}
}

// The cards give the public name in DHCP, or no name at all: never that of
// the VM.
func TestDHCPHostname(t *testing.T) {
	named := dhcpIPv4("portable-de-lucie")
	if value[string](named, "dhcp-hostname") != "portable-de-lucie" || !value[bool](named, "dhcp-send-hostname") {
		t.Fatalf("named: %v", named)
	}
	none := dhcpIPv4("")
	if _, ok := none["dhcp-hostname"]; ok || value[bool](none, "dhcp-send-hostname") {
		t.Fatalf("none: %v", none)
	}
	wifi := settings(&netvmv1.Connection{Id: "a", Ssid: []byte("x")}, "", false, "pc")
	wired := wiredSettings(&netvmv1.Wired{Mac: "52:54:00:00:00:01"}, "pc")
	if value[string](wifi["ipv4"], "dhcp-hostname") != "pc" || value[string](wired["ipv4"], "dhcp-hostname") != "pc" {
		t.Fatalf("connections: %v, %v", wifi["ipv4"], wired["ipv4"])
	}
}
