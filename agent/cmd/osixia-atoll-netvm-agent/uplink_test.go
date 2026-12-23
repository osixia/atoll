package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
	"google.golang.org/protobuf/proto"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
)

// Of what DHCP gives, the address and its mask, the gateway, four resolvers
// and four time servers leave the VM, nothing else (ARCHITECTURE.md 11.6.3,
// « Réseau reçu par DHCP »).
func TestUplinkKeepsOnlyListedOptions(t *testing.T) {
	const config, dhcp = dbus.ObjectPath("/ip4"), dbus.ObjectPath("/dhcp4")
	address := func(a string) map[string]dbus.Variant { return variants(map[string]any{"address": a}) }
	read := func(p dbus.ObjectPath, iface string) (map[string]dbus.Variant, error) {
		switch {
		case p == config && iface == nmIP4:
			return variants(map[string]any{
				"AddressData": []map[string]dbus.Variant{variants(map[string]any{"address": "192.0.2.20", "prefix": uint32(24)}), variants(map[string]any{"address": "198.51.100.9", "prefix": uint32(8)})},
				"Gateway":     "192.0.2.1",
				"NameserverData": []map[string]dbus.Variant{address("192.0.2.2"), address("leak-name.example"), address("2001:db8::1"),
					address("192.0.2.3"), address("192.0.2.4"), address("192.0.2.5"), address("192.0.2.6")},
				"Domains":        []string{"leak-domain.example"},
				"Searches":       []string{"leak-search.example"},
				"DnsOptions":     []string{"leak-option"},
				"RouteData":      []map[string]dbus.Variant{variants(map[string]any{"dest": "203.0.113.0", "prefix": uint32(24), "next-hop": "192.0.2.77"})},
				"WinsServerData": []string{"192.0.2.88"},
			}), nil
		case p == dhcp && iface == nmDHCP4:
			return variants(map[string]any{"Options": variants(map[string]any{
				"ntp_servers":      "192.0.2.10 leak-ntp.example 192.0.2.11 192.0.2.12 192.0.2.13 192.0.2.14",
				"host_name":        "leak-host",
				"domain_name":      "leak-domain.example",
				"domain_search":    "leak-search.example",
				"wpad":             "http://leak-wpad.example/",
				"interface_mtu":    "576",
				"static_routes":    "203.0.113.0/24 192.0.2.77",
				"root_path":        "leak-root",
				"dhcp_server_name": "leak-server",
			})}), nil
		}
		return nil, errors.New("not read")
	}
	active := variants(map[string]any{"Ip4Config": config, "Dhcp4Config": dhcp, "Type": "802-3-ethernet", "Id": "leak-connection"})
	got := (&manager{}).uplink4(active, read)
	want := &netvmv1.Uplink{Address: "192.0.2.20/24", Gateway: "192.0.2.1",
		Resolvers: []string{"192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"},
		Ntp:       []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"}}
	if !proto.Equal(got, want) {
		t.Errorf("leaves the VM: %v", got)
	}
	// Another field would be another thing that leaves: the list of the
	// architecture first.
	var fields []string
	for i := range got.ProtoReflect().Descriptor().Fields().Len() {
		fields = append(fields, string(got.ProtoReflect().Descriptor().Fields().Get(i).Name()))
	}
	if list := strings.Join(fields, " "); list != "address gateway resolvers ntp wifi" {
		t.Errorf("fields of Uplink: %s", list)
	}
}
