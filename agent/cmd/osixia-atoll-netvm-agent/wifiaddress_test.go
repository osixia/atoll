package main

import (
	"testing"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

// A Wi-Fi network with a fixed address gets it in NetworkManager; without,
// it waits for one less than the time of a join, so that it fails with its
// reason.
func TestWiFiAddressSettings(t *testing.T) {
	n := &netvmv1.Connection{Id: "aaaaaaaaaaaa", Ssid: []byte("Maison"), Security: netvmv1.Security_SECURITY_OPEN}
	auto := settings(n, "", false, "")["ipv4"]
	if value[string](auto, "method") != "auto" || value[int32](auto, "dhcp-timeout") != int32(wifiDHCPTime.Seconds()) || wifiDHCPTime >= joinTime {
		t.Fatalf("automatic: %v", auto)
	}
	n.Address = &netvmv1.Static{Address: "192.168.1.20/24", Gateway: "192.168.1.1", Resolvers: []string{"192.168.1.1"}}
	fixed := settings(n, "", false, "")["ipv4"]
	if value[string](fixed, "method") != "manual" || value[string](fixed, "gateway") != "192.168.1.1" || len(value[[]uint32](fixed, "dns")) != 1 {
		t.Fatalf("fixed: %v", fixed)
	}
}
