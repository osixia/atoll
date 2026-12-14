package netvm

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// A fixed address as the person writes it, read and checked by osixia-atoll-agent
// alone (ARCHITECTURE.md 11.6.3).
func TestFixedAddress(t *testing.T) {
	for _, c := range []struct {
		in   *agentv1.WiredAddress
		want *netvmv1.Static
	}{
		{&agentv1.WiredAddress{Address: "192.168.1.20", Mask: "/24"},
			&netvmv1.Static{Address: "192.168.1.20/24", Gateway: "192.168.1.1", Resolvers: []string{"192.168.1.1"}}},
		{&agentv1.WiredAddress{Address: " 10.0.5.9 ", Mask: "255.255.0.0", Gateway: "10.0.0.254", Resolvers: []string{"9.9.9.9", "", "9.9.9.9"}},
			&netvmv1.Static{Address: "10.0.5.9/16", Gateway: "10.0.0.254", Resolvers: []string{"9.9.9.9"}}},
		// The first address of the network, its own gateway: none.
		{&agentv1.WiredAddress{Address: "192.168.1.1", Mask: "24"}, &netvmv1.Static{Address: "192.168.1.1/24"}},
	} {
		got, err := staticOf(c.in)
		if err != nil || got.Address != c.want.Address || got.Gateway != c.want.Gateway || len(got.Resolvers) != len(c.want.Resolvers) ||
			len(got.Resolvers) > 0 && got.Resolvers[0] != c.want.Resolvers[0] {
			t.Fatalf("%v: %v, %v", c.in, got, err)
		}
	}
	for name, in := range map[string]*agentv1.WiredAddress{
		"not an address":     {Address: "192.168.1", Mask: "24"},
		"IPv6":               {Address: "fe80::1", Mask: "64"},
		"loopback":           {Address: "127.0.0.2", Mask: "8"},
		"link alone":         {Address: "169.254.1.2", Mask: "16"},
		"group":              {Address: "224.0.0.5", Mask: "24"},
		"reserved":           {Address: "250.1.1.1", Mask: "24"},
		"the network":        {Address: "192.168.1.0", Mask: "24"},
		"its broadcast":      {Address: "192.168.1.255", Mask: "24"},
		"half of Internet":   {Address: "64.0.0.2", Mask: "/1"},
		"no mask":            {Address: "192.168.1.20"},
		"holed mask":         {Address: "192.168.1.20", Mask: "255.0.255.0"},
		"gateway elsewhere":  {Address: "192.168.1.20", Mask: "24", Gateway: "192.168.2.1"},
		"gateway itself":     {Address: "192.168.1.20", Mask: "24", Gateway: "192.168.1.20"},
		"resolver loopback":  {Address: "192.168.1.20", Mask: "24", Resolvers: []string{"127.0.0.53"}},
		"too many resolvers": {Address: "192.168.1.20", Mask: "24", Resolvers: []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1"}},
	} {
		if s, err := staticOf(in); err == nil {
			t.Errorf("%s: accepted %v", name, s)
		}
	}
}

// What the VM receives is checked again, as any configuration.
func TestValidateWired(t *testing.T) {
	login := &netvmv1.Enterprise{Method: netvmv1.EnterpriseMethod_ENTERPRISE_METHOD_PEAP, Identity: "marie", Password: "secret", Domain: "radius.exemple.fr"}
	good := []*netvmv1.Wired{{Mac: "52:54:00:12:34:56", Address: &netvmv1.Static{Address: "192.168.1.20/24", Gateway: "192.168.1.1"}, Enterprise: login}}
	if err := ValidateConfig(&netvmv1.Config{Wired: good}); err != nil {
		t.Fatal(err)
	}
	for name, w := range map[string]*netvmv1.Wired{
		"empty":           {Mac: "52:54:00:12:34:56"},
		"MAC":             {Mac: "52:54:00:12:34:5G", Address: good[0].Address},
		"not a prefix":    {Mac: "52:54:00:12:34:56", Address: &netvmv1.Static{Address: "192.168.1.20"}},
		"not canonical":   {Mac: "52:54:00:12:34:56", Address: &netvmv1.Static{Address: "192.168.001.20/24"}},
		"too wide":        {Mac: "52:54:00:12:34:56", Address: &netvmv1.Static{Address: "10.0.0.2/7"}},
		"gateway outside": {Mac: "52:54:00:12:34:56", Address: &netvmv1.Static{Address: "192.168.1.20/24", Gateway: "10.0.0.1"}},
		"account":         {Mac: "52:54:00:12:34:56", Enterprise: &netvmv1.Enterprise{Method: login.Method, Identity: "marie", Password: "secret"}},
	} {
		if err := ValidateConfig(&netvmv1.Config{Wired: []*netvmv1.Wired{w}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	twice := []*netvmv1.Wired{good[0], {Mac: good[0].Mac, Enterprise: login}}
	if err := ValidateConfig(&netvmv1.Config{Wired: twice}); err == nil {
		t.Error("the same card twice")
	}
}

// The settings of a card, kept by osixia-atoll-agent, each changed alone; the card
// waits for an address before it is asked.
func TestConfigureEthernet(t *testing.T) {
	const mac = "52:54:00:12:34:56"
	m := &Manager{Config: Config{Store: filepath.Join(t.TempDir(), "network.pb")}}
	if err := m.ConfigureEthernet(mac, &agentv1.WiredSettings{Address: &agentv1.WiredAddress{Address: "192.168.1.20", Mask: "24"}}); err != errNoCard {
		t.Fatalf("a card the VM does not have: %v", err)
	}
	status := &netvmv1.Status{Ethernet: []*netvmv1.Ethernet{{Mac: mac, Carrier: true, Enabled: true, Eapol: true}}}
	start := time.Now()
	m.status = status
	m.waitAddress(status, start)
	if c := m.ethernetCard(status.Ethernet[0], start.Add(noAddressAfter/2)); c.NoAddress || !c.AsksLogin {
		t.Fatalf("too early: %v", c)
	}
	if c := m.ethernetCard(status.Ethernet[0], start.Add(noAddressAfter)); !c.NoAddress {
		t.Fatalf("waiting: %v", c)
	}
	if err := m.ConfigureEthernet(mac, &agentv1.WiredSettings{Address: &agentv1.WiredAddress{Address: "192.168.1.20", Mask: "33"}}); err != errBadMask {
		t.Fatalf("mask: %v", err)
	}
	if err := m.ConfigureEthernet(mac, &agentv1.WiredSettings{Address: &agentv1.WiredAddress{Address: "192.168.1.20", Mask: "24"}}); err != nil {
		t.Fatal(err)
	}
	login := &agentv1.EnterpriseLogin{Method: agentv1.EnterpriseMethod_ENTERPRISE_METHOD_TTLS, Identity: " marie ", Password: "secret", Domain: "radius.exemple.fr"}
	if err := m.ConfigureEthernet(mac, &agentv1.WiredSettings{Enterprise: login}); err != nil {
		t.Fatal(err)
	}
	w := m.wired(mac)
	if w == nil || w.Address.GetAddress() != "192.168.1.20/24" || w.Enterprise.GetIdentity() != "marie" {
		t.Fatalf("kept: %v", w)
	}
	host, vm := net.Pipe()
	defer host.Close()
	defer vm.Close()
	m.port = host
	status = &netvmv1.Status{Generation: m.config.Generation, Ethernet: []*netvmv1.Ethernet{{Mac: mac, Carrier: true, Enabled: true, Connected: true}},
		Uplink: &netvmv1.Uplink{Address: "192.168.1.20/24"}, Connectivity: netvmv1.Connectivity_CONNECTIVITY_LIMITED}
	m.status = status
	m.waitAddress(status, start)
	c := m.ethernetCard(status.Ethernet[0], start.Add(time.Hour))
	if c.NoAddress || c.Address.GetAddress() != "192.168.1.20" || c.Address.GetMask() != "24" || c.Identity != "marie" || !c.Unreachable {
		t.Fatalf("shown: %v", c)
	}
	m.port = nil
	// Back to the automatic, the account stays; forgotten, nothing is left.
	if err := m.ConfigureEthernet(mac, &agentv1.WiredSettings{Automatic: true}); err != nil {
		t.Fatal(err)
	}
	if w := m.wired(mac); w == nil || w.Address != nil || w.Enterprise == nil {
		t.Fatalf("automatic: %v", w)
	}
	if err := m.ConfigureEthernet(mac, &agentv1.WiredSettings{ForgetLogin: true}); err != nil {
		t.Fatal(err)
	}
	if m.wired(mac) != nil {
		t.Fatal("settings left")
	}
	// Read back from the store.
	if err := m.ConfigureEthernet(mac, &agentv1.WiredSettings{Address: &agentv1.WiredAddress{Address: "10.1.2.3", Mask: "255.255.255.0"}}); err != nil {
		t.Fatal(err)
	}
	stored, err := readAll(m.Config.Store)
	if err != nil || len(stored.Wired) != 1 || stored.Wired[0].Address.GetGateway() != "10.1.2.1" {
		t.Fatalf("store: %v, %v", stored, err)
	}
	// The settings of a card, an account of an enterprise network
	// included, are the person's: never in the store of the computer.
	if computer, err := readStore(m.Config.Store); err != nil || len(computer.Wired) != 0 || len(computer.EthernetDisabled) != 0 {
		t.Fatalf("settings of the cards at the computer: %v, %v", computer, err)
	}
}
