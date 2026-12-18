package netvm

import (
	"testing"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"google.golang.org/protobuf/proto"
)

// Only a transition to full connectivity on the current uplink counts.
// The watch must see the retry before it sees the new network state.
func TestInternetRestored(t *testing.T) {
	events := make(chan int, 12)
	_, vm, ctx := joined(t, func(m *Manager) {
		restored := 0
		m.InternetRestored = func() { restored++ }
		m.Changed = func() { events <- restored }
	})
	check := func(want int) {
		t.Helper()
		select {
		case got := <-events:
			if got != want {
				t.Fatalf("Internet restored %d times, want %d", got, want)
			}
		case <-ctx.Done():
			t.Fatal("no change reported")
		}
	}
	check(0) // initial networks in range
	send := func(generation uint64, connectivity netvmv1.Connectivity, address string) {
		s := &netvmv1.Status{Generation: generation, Connectivity: connectivity}
		if address != "" {
			s.Uplink = &netvmv1.Uplink{Address: address, Gateway: "192.0.2.1"}
		}
		vm.send(&netvmv1.VmMessage{Body: &netvmv1.VmMessage_Status{Status: s}})
	}
	const full = netvmv1.Connectivity_CONNECTIVITY_FULL
	send(0, full, "192.0.2.2/24")
	send(1, full, "")
	check(0)
	send(1, netvmv1.Connectivity_CONNECTIVITY_PORTAL, "192.0.2.2/24")
	check(0)
	send(1, full, "192.0.2.2/24")
	check(1)
	send(1, full, "192.0.2.2/24")
	send(1, full, "192.0.2.3/24")
	check(1)
	send(1, netvmv1.Connectivity_CONNECTIVITY_LIMITED, "192.0.2.3/24")
	check(1)
	send(1, full, "192.0.2.3/24")
	check(2)
}

// What the tunnels depend on changes with another network, address,
// gateway, resolvers or test of the network, never with the same state
// again (ARCHITECTURE.md 9.3).
func TestUplinkChanges(t *testing.T) {
	m := &Manager{}
	if m.uplink() != "" {
		t.Fatal("an uplink without the VM")
	}
	base := &netvmv1.Status{
		Uplink:       &netvmv1.Uplink{Address: "192.168.1.20/24", Gateway: "192.168.1.1", Resolvers: []string{"192.168.1.1"}, Wifi: true},
		Active:       &netvmv1.Active{Connection: "home", State: netvmv1.ActiveState_ACTIVE_STATE_CONNECTED},
		Connectivity: netvmv1.Connectivity_CONNECTIVITY_PORTAL,
		Wifi:         &netvmv1.Wifi{Present: true, Networks: []*netvmv1.Network{{Ssid: []byte("home"), Signal: 70}}},
	}
	m.status = base
	key := m.uplink()
	if key == "" {
		t.Fatal("no uplink")
	}
	same := proto.Clone(base).(*netvmv1.Status)
	same.Wifi.Networks[0].Signal = 40
	m.status = same
	if m.uplink() != key {
		t.Fatal("another signal is another network")
	}
	for name, edit := range map[string]func(*netvmv1.Status){
		"address":      func(s *netvmv1.Status) { s.Uplink.Address = "192.168.1.21/24" },
		"gateway":      func(s *netvmv1.Status) { s.Uplink.Gateway = "192.168.1.254" },
		"resolvers":    func(s *netvmv1.Status) { s.Uplink.Resolvers = []string{"9.9.9.9"} },
		"way":          func(s *netvmv1.Status) { s.Uplink.Wifi = false },
		"network":      func(s *netvmv1.Status) { s.Active.Connection = "office" },
		"portal ended": func(s *netvmv1.Status) { s.Connectivity = netvmv1.Connectivity_CONNECTIVITY_FULL },
	} {
		s := proto.Clone(base).(*netvmv1.Status)
		edit(s)
		m.status = s
		if m.uplink() == key {
			t.Fatalf("%s: the same network", name)
		}
	}
}

func TestDiagnosis(t *testing.T) {
	m := &Manager{}
	for _, c := range []struct {
		status *netvmv1.Status
		want   string
	}{
		{nil, "Cet ordinateur n’est connecté à aucun réseau."},
		{&netvmv1.Status{Connectivity: netvmv1.Connectivity_CONNECTIVITY_IPV6_ONLY}, "Atoll ne peut pas accéder à Internet sur ce réseau IPv6. Essayez un autre réseau."},
		{&netvmv1.Status{}, "Cet ordinateur n’est connecté à aucun réseau."},
		{&netvmv1.Status{Uplink: &netvmv1.Uplink{Address: "10.0.0.2/24"}}, "Le réseau ne donne pas accès à Internet."},
		{&netvmv1.Status{Uplink: &netvmv1.Uplink{Address: "10.0.0.2/24", Gateway: "10.0.0.1"}, Connectivity: netvmv1.Connectivity_CONNECTIVITY_PORTAL}, "Le réseau demande de se connecter sur sa page."},
		{&netvmv1.Status{Uplink: &netvmv1.Uplink{Address: "10.0.0.2/24", Gateway: "10.0.0.1"}, Connectivity: netvmv1.Connectivity_CONNECTIVITY_LIMITED}, "Le réseau ne donne pas accès à Internet."},
		// Without a test of the network, or with Internet, the network
		// explains nothing.
		{&netvmv1.Status{Uplink: &netvmv1.Uplink{Address: "10.0.0.2/24", Gateway: "10.0.0.1"}}, ""},
		{&netvmv1.Status{Uplink: &netvmv1.Uplink{Address: "10.0.0.2/24", Gateway: "10.0.0.1"}, Connectivity: netvmv1.Connectivity_CONNECTIVITY_FULL}, ""},
	} {
		m.status = c.status
		if got := m.Diagnosis(); got != c.want {
			t.Fatalf("%v: %q, want %q", c.status, got, c.want)
		}
	}
}
