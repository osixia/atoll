package main

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

// Two tunnels with the same DNS: the names asked from the address of each
// lead into it alone, never into the other (ARCHITECTURE.md 11.6.3).
func TestPartialConfigurationAcknowledgesFailure(t *testing.T) {
	for _, step := range []string{"rule del", "link del", "route flush", "none"} {
		t.Run(step, func(t *testing.T) {
			v := &tunnels{config: &vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{{Id: "old"}}}, rules: []int{1000}, command: func(path, input string, args ...string) (string, error) {
				if len(args) > 1 && args[0]+" "+args[1] == step {
					return "", errors.New("command failed")
				}
				return "", nil
			}}
			c := &vpnvmv1.Config{Generation: 7, Tunnels: []*vpnvmv1.Tunnel{{Id: "new"}}}
			err := v.apply(c)
			status := v.status().GetStatus()
			if status.Generation != 7 || status.Failed != (step != "none") || (err != nil) != (step != "none") {
				t.Fatalf("step %s, error %v, status %v", step, err, status)
			}
		})
	}
}

func TestSameDNSInTwoTunnels(t *testing.T) {
	a := &vpnvmv1.Tunnel{Id: "a", Sources: []string{"10.203.0.2"}, Dns: []string{"10.9.0.53"}, DnsSource: "10.203.254.16"}
	b := &vpnvmv1.Tunnel{Id: "b", Sources: []string{"10.203.1.2"}, Dns: []string{"10.9.0.53"}, DnsSource: "10.203.254.17"}
	ra, rb := tunnelRules(a, "eth0"), tunnelRules(b, "eth0")
	for _, r := range ra {
		if slices.ContainsFunc(rb, func(o []string) bool { return slices.Equal(o, r) }) {
			t.Fatalf("the same rule %v leads into both tunnels", r)
		}
	}
	if !slices.ContainsFunc(ra, func(r []string) bool {
		return slices.Equal(r, []string{"iif", "eth0", "from", "10.203.254.16/32", "to", "10.9.0.53/32"})
	}) {
		t.Fatalf("rules of a: %v", ra)
	}
	// Without its address, no rule takes its DNS.
	a.DnsSource = ""
	for _, r := range tunnelRules(a, "eth0") {
		if slices.Contains(r, "to") {
			t.Fatalf("a DNS rule without its address: %v", r)
		}
	}
}

// The connections of an environment that starts or stops using the
// tunnels are forgotten while no environment is routed, after the former
// rules go and before the new ones come; a failure routes nothing and is
// retried at the next configuration. The first configuration and one with
// the same sources forget nothing.
func TestSourcesForgetTrackedConnections(t *testing.T) {
	var events []string
	failing := false
	v := &tunnels{changed: make(chan struct{}, 1), command: func(path, input string, args ...string) (string, error) {
		if len(args) > 1 && args[0] == "rule" {
			events = append(events, "rule "+args[1])
		}
		return "", nil
	}, forget: func(addrs []netip.Addr) error {
		var names []string
		for _, a := range addrs {
			names = append(names, a.String())
		}
		slices.Sort(names)
		events = append(events, "forget "+strings.Join(names, ","))
		if failing {
			return errors.New("ctnetlink failed")
		}
		return nil
	}}
	config := func(generation uint64, sources ...string) *vpnvmv1.Config {
		return &vpnvmv1.Config{Generation: generation, Tunnels: []*vpnvmv1.Tunnel{{Id: "0123456789ab", Sources: sources}}}
	}
	step := func(c *vpnvmv1.Config, fails bool, want ...string) {
		t.Helper()
		events = nil
		if err := v.apply(c); (err != nil) != fails {
			t.Fatalf("configuration %d: %v", c.Generation, err)
		}
		if !slices.Equal(events, want) {
			t.Fatalf("configuration %d: %q, want %q", c.Generation, events, want)
		}
	}
	step(config(1, "10.203.0.2", "10.203.1.2"), false, "rule add", "rule add")
	step(config(2, "10.203.0.2", "10.203.1.2"), false, "rule del", "rule del", "rule add", "rule add")
	// The islet of index 1 removed, then another receiving its index.
	step(config(3, "10.203.0.2"), false, "rule del", "rule del", "forget 10.203.1.2", "rule add")
	failing = true
	step(config(4, "10.203.0.2", "10.203.1.2", "10.203.2.2"), true, "rule del", "forget 10.203.1.2,10.203.2.2")
	failing = false
	step(config(5, "10.203.0.2", "10.203.1.2"), false, "forget 10.203.1.2,10.203.2.2", "rule add", "rule add")
}

// What leads into a tunnel comes from the clear link (the environments and
// the DNS) or from the VM itself (its probe), never from another tunnel: a
// server cannot send into its tunnel a packet with the source of an
// environment of another tunnel and have it routed there.
func TestTunnelRulesTakeTheirEntry(t *testing.T) {
	tunnel := &vpnvmv1.Tunnel{Id: "0123456789ab", Sources: []string{"10.203.0.2"}, Dns: []string{"10.9.0.53"}, DnsSource: "10.203.254.16", Addresses: []string{"10.8.0.2/32"}, Probe: "https://intranet.example.org/"}
	rules := tunnelRules(tunnel, "eth0")
	want := [][]string{
		{"iif", "eth0", "from", "10.203.0.2/32"},
		{"iif", "eth0", "from", "10.203.254.16/32", "to", "10.9.0.53/32"},
		{"iif", "lo", "from", "10.8.0.2/32"},
	}
	if !slices.EqualFunc(rules, want, slices.Equal) {
		t.Fatalf("rules %q, want %q", rules, want)
	}
}

// What enters by a tunnel, WireGuard or IKEv2 (both named by
// vpnvm.Interface), leaves by the clear link only: a server cannot have
// this VM carry a packet of its own to the encrypted side, unmasked, nor
// into another tunnel. The replies to the environments and to the DNS of
// the tunnels go out by the clear link; the probes, sent by the VM itself,
// are not forwarded. A name of link that nft would not read as is is
// refused.
func TestForwardFromTunnelToClearOnly(t *testing.T) {
	table, err := masking("eth0")
	if err != nil {
		t.Fatal(err)
	}
	var forward []string
	in := false
	for _, line := range strings.Split(table, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "chain "):
			in = line == "chain forward {"
		case in:
			forward = append(forward, line)
		}
	}
	drop := `iifname "aw*" oifname != "eth0" drop`
	if !slices.Contains(forward, drop) {
		t.Fatalf("forward %q, want %q", forward, drop)
	}
	for _, line := range forward {
		if strings.HasSuffix(line, " accept") {
			t.Fatalf("forward accepts before the drop: %q", line)
		}
	}
	if !strings.HasPrefix(vpnvm.Interface("0123456789ab"), "aw") {
		t.Fatal("a tunnel is not matched by aw*")
	}
	for _, name := range []string{"", "aw0123456789ab", `eth0" accept`, "eth0 ", "abcdefghijklmnop"} {
		if _, err := masking(name); err == nil {
			t.Fatalf("clear link %q accepted", name)
		}
	}
}

// The same connection passed from WireGuard to IKEv2, or back, has its
// interface made again, of its new type, while nothing is routed to it.
func TestInterfaceMadeAgainForAnotherKind(t *testing.T) {
	swanctlDir = t.TempDir()
	kinds, routed := map[string]string{}, 0
	v := &tunnels{changed: make(chan struct{}, 1), forget: func([]netip.Addr) error { return nil }}
	v.vici = fakeCharon(t, func() []*viciSection { return nil })
	v.command = func(path, input string, args ...string) (string, error) {
		if path != ip || len(args) < 2 {
			return "", nil
		}
		value := func(name string) string { return args[slices.Index(args, name)+1] }
		switch args[0] + " " + args[1] {
		case "rule add":
			routed++
		case "rule del":
			routed--
		case "link show":
			if kinds[value("dev")] == "" {
				return "", errors.New("no such device")
			}
		case "link add":
			kinds[value("dev")] = value("type")
		case "link del":
			if routed != 0 {
				t.Error("interface removed while still routed")
			}
			delete(kinds, value("dev"))
		}
		return "", nil
	}
	ike := ikeTunnel()
	wireguard := &vpnvmv1.Tunnel{Id: ike.Id, Endpoint: "198.51.100.7:51820", Addresses: []string{"10.9.0.2/32"}, AllowedIps: []string{"10.9.0.0/24"},
		PrivateKey: make([]byte, 32), PeerKey: make([]byte, 32), Sources: []string{"10.203.0.2"}}
	for i, c := range []struct {
		tunnel *vpnvmv1.Tunnel
		want   string
	}{{wireguard, "wireguard"}, {ike, "vti"}, {wireguard, "wireguard"}} {
		if err := v.apply(&vpnvmv1.Config{Generation: uint64(i + 1), Tunnels: []*vpnvmv1.Tunnel{c.tunnel}}); err != nil {
			t.Fatal(err)
		}
		if got := kinds[vpnvm.Interface(ike.Id)]; got != c.want {
			t.Fatalf("step %d: interface of type %q, want %q", i, got, c.want)
		}
	}
}
