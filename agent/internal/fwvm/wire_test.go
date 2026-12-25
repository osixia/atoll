package fwvm

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"testing"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	"github.com/osixia/atoll/contracts/frame"
)

func TestValidateDirect(t *testing.T) {
	ok := &fwvmv1.Plan{Environments: []*fwvmv1.Environment{{Index: 3, Required: true,
		Dns: []*fwvmv1.DnsRoute{{Domain: "vpn.example.org", Direct: true}}, Direct: []string{"192.0.2.123:123"}}}}
	if err := Validate(ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*fwvmv1.Environment{
		{Dns: []*fwvmv1.DnsRoute{{Domain: ".", Direct: true}}}, // every name outside the tunnels
		{Dns: []*fwvmv1.DnsRoute{{Domain: "vpn.example.org", Server: "10.9.0.1", Direct: true}}},
		{Direct: []string{"192.0.2.123"}},
		{Direct: []string{"[2001:db8::1]:123"}},
		{Direct: []string{"192.0.2.1:123", "192.0.2.2:123", "192.0.2.3:123", "192.0.2.4:123", "192.0.2.5:123", "192.0.2.6:123", "192.0.2.7:123", "192.0.2.8:123", "192.0.2.9:123"}},
	} {
		if Validate(&fwvmv1.Plan{Environments: []*fwvmv1.Environment{bad}}) == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestLocalNetwork(t *testing.T) {
	for address, want := range map[string]string{
		"172.16.51.101/24": "172.16.51.0/24",
		"192.168.1.20/16":  "192.168.0.0/16",
		"10.1.2.3/30":      "10.1.2.0/30",
		"10.1.2.3/8":       "",
		"8.8.8.8/24":       "",
		"100.64.0.1/24":    "100.64.0.0/24",
		"100.64.0.1/10":    "",
		"169.254.1.1/24":   "",
		"0.0.0.0/0":        "",
		"172.32.0.1/24":    "",
		"fd00::1/64":       "",
		"":                 "",
		"not an address":   "",
	} {
		if got := LocalNetwork(address); got != want {
			t.Errorf("%q: %q, not %q", address, got, want)
		}
	}
}

// A local network only as LocalNetwork gives it, for an environment that
// reaches it or the captive portal VM only.
func TestValidateLocalNetwork(t *testing.T) {
	for network, want := range map[string]bool{"172.16.51.0/24": true, "172.16.51.101/24": false, "8.8.8.0/24": false, "0.0.0.0/0": false, "10.0.0.0/8": false} {
		for _, e := range []*fwvmv1.Environment{{Web: true}, {Local: true}} {
			e.Network = network
			if err := Validate(&fwvmv1.Plan{Environments: []*fwvmv1.Environment{e}}); (err == nil) != want {
				t.Errorf("%s: %v", network, err)
			}
		}
	}
	if Validate(&fwvmv1.Plan{Environments: []*fwvmv1.Environment{{Index: 0, Network: "172.16.51.0/24"}}}) == nil {
		t.Error("a local network given to an environment that does not reach it")
	}
	// Another network takes the former one away.
	at := func(network string) *fwvmv1.Plan {
		return &fwvmv1.Plan{Environments: []*fwvmv1.Environment{{Local: true, Network: network}}}
	}
	if Widens(at("192.168.1.0/24"), at("192.168.2.0/24")) || Widens(at("192.168.1.0/24"), at("")) || !Widens(at("192.168.1.0/24"), at("192.168.1.0/24")) {
		t.Error("a change of network not seen as one")
	}
}

// What goes directly by the network at the office is any destination an
// organisation declares, all for a connection that carries everything, but
// not the addresses of a link alone nor multicast; its pages are private.
func TestValidateInternal(t *testing.T) {
	ok := &fwvmv1.Plan{Presence: 1, Environments: []*fwvmv1.Environment{{Index: 0, Internal: []string{"10.20.0.0/16", "100.64.0.0/10", "198.51.100.0/24", "0.0.0.0/0"}, Probes: []string{"10.20.0.10:443", "100.64.1.2:8443"},
		Dns: []*fwvmv1.DnsRoute{{Domain: ".", Server: "198.51.100.53", Internal: true}}}}}
	if err := Validate(ok); err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]*fwvmv1.Environment{
		"link alone":         {Internal: []string{"169.254.0.0/16"}},
		"multicast":          {Internal: []string{"239.1.0.0/16"}},
		"unmasked":           {Internal: []string{"10.20.0.1/16"}},
		"public probe":       {Probes: []string{"192.0.2.10:443"}},
		"probe without port": {Probes: []string{"10.20.0.10:0"}},
		"multicast DNS":      {Dns: []*fwvmv1.DnsRoute{{Domain: ".", Server: "224.0.0.251", Internal: true}}},
		"direct internal":    {Dns: []*fwvmv1.DnsRoute{{Domain: "vpn.example.org", Direct: true, Internal: true}}},
	} {
		if err := Validate(&fwvmv1.Plan{Presence: 1, Environments: []*fwvmv1.Environment{e}}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Nothing directly without the presence it rests on.
	for name, e := range map[string]*fwvmv1.Environment{
		"destination": {Internal: []string{"10.20.0.0/16"}},
		"names":       {Dns: []*fwvmv1.DnsRoute{{Domain: ".", Server: "10.20.0.53", Internal: true}}},
		"DNS":         {Direct: []string{"10.20.0.53:53"}},
	} {
		p := &fwvmv1.Plan{Environments: []*fwvmv1.Environment{e}}
		if Validate(p) == nil {
			t.Errorf("%s accepted without presence", name)
		}
		p.Presence = 1
		if err := Validate(p); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		p = Withdrawn(p)
		p.Presence = 0
		if e := p.Environments[0]; len(e.Internal)+len(e.Direct) != 0 || len(e.Dns) == 1 && !e.Dns[0].Shut {
			t.Errorf("%s left once withdrawn: %v", name, e)
		}
	}
}

// The largest plan Validate takes goes to the VM in one frame: every islet
// with the most destinations and names never leaves them all without
// network.
func TestLargestPlanFits(t *testing.T) {
	domain := strings.Repeat(strings.Repeat("a", 62)+".", 4)[:251]
	p := &fwvmv1.Plan{}
	for i := range MaxEnvironments {
		e := &fwvmv1.Environment{Index: uint32(i), Required: true}
		for n := range MaxPrefixes {
			e.Open = append(e.Open, fmt.Sprintf("100.100.%d.100/32", 100+n))
		}
		for range maxRoutes {
			e.Dns = append(e.Dns, &fwvmv1.DnsRoute{Domain: domain, Server: "100.100.100.100", Source: vpnvm.DNSSource(0)})
		}
		p.Environments = append(p.Environments, e)
	}
	if err := Validate(p); err != nil {
		t.Fatal(err)
	}
	m := &fwvmv1.HostMessage{Body: &fwvmv1.HostMessage_Plan{Plan: p}}
	var wire bytes.Buffer
	if err := frame.Write(&wire, m, MaxPlan); err != nil {
		t.Fatal(err)
	}
	port, _ := net.Pipe()
	defer port.Close()
	sent := &plans{Conn: port}
	if err := (&Manager{}).send(t.Context(), sent, p); err != nil || sent.n != wire.Len() {
		t.Fatalf("sent %d bytes of %d: %v", sent.n, wire.Len(), err)
	}
}

// plans counts what is sent to the VM.
type plans struct {
	net.Conn
	n int
}

func (p *plans) Write(b []byte) (int, error) { p.n += len(b); return len(b), nil }
