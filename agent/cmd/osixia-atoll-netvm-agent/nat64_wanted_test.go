package main

import (
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

// A local IPv4 without a way out and IPv6 seen limited, as on a box whose
// IPv4 goes nowhere, still asks for the translation; a portal, or Internet
// in IPv4, does not.
func TestNAT64WantedFollowsConnectivity(t *testing.T) {
	resolver := []byte{0x2a, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53}
	read := func(four, six uint32) propertyReader {
		return func(path dbus.ObjectPath, iface string) (map[string]dbus.Variant, error) {
			switch iface {
			case nmIP6:
				return map[string]dbus.Variant{"Gateway": dbus.MakeVariant("fe80::1"), "Nameservers": dbus.MakeVariant([][]byte{resolver})}, nil
			case nmDevice:
				return map[string]dbus.Variant{"Ip4Connectivity": dbus.MakeVariant(four), "Ip6Connectivity": dbus.MakeVariant(six)}, nil
			}
			return nil, errors.New("unknown")
		}
	}
	active := map[string]dbus.Variant{
		"Ip6Config": dbus.MakeVariant(dbus.ObjectPath("/ip6/1")),
		"Devices":   dbus.MakeVariant([]dbus.ObjectPath{"/device/1"}),
	}
	uplink := &netvmv1.Uplink{Gateway: "192.168.1.1"}
	for _, c := range []struct {
		four, six uint32
		wanted    bool
	}{
		{3, 4, true},  // IPv4 limited, IPv6 full
		{3, 3, true},  // both limited: the prefix decides
		{1, 3, true},  // no IPv4, IPv6 limited
		{4, 4, false}, // Internet in IPv4
		{2, 3, false}, // a portal in IPv4
		{3, 2, false}, // a portal in IPv6
		{3, 1, false}, // no IPv6 at all
	} {
		w := nat64Wanted(active, uplink, read(c.four, c.six))
		if got := len(w.resolvers) > 0; got != c.wanted {
			t.Errorf("IPv4 %d, IPv6 %d: wanted %v (%s)", c.four, c.six, got, w.why)
		}
	}
}
