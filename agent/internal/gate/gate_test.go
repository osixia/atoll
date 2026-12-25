package gate

import (
	"context"
	"slices"
	"strings"
	"testing"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
)

func plan() *fwvmv1.Plan {
	return &fwvmv1.Plan{TunnelServers: []*fwvmv1.Server{{Endpoint: "198.51.100.7:51820", Source: "10.203.255.2"}}, Environments: []*fwvmv1.Environment{
		{Index: 0},
		{Index: 1, Open: []string{"10.9.0.0/24"}, Shut: []string{"10.8.0.0/24"}},
		{Index: 2, Required: true, Closed: true, Shut: []string{"10.9.0.0/24"}},
	}}
}

func TestRules(t *testing.T) {
	g := &Gate{Links: Indices(3), Uplink: "at-fwu"}
	rules := g.Rules(plan())
	for _, want := range []string{
		// Direct, by the uplink only, masked behind it.
		`forward iifname "at-env0" oifname "at-fwu" accept`,
		`postrouting oifname "at-fwu" ip saddr 10.203.0.2 masquerade`,
		// A tunnel up through the VPN VM, a tunnel down refused, not direct.
		`forward iifname "at-env1" oifname "at-vpnc" ip daddr 10.9.0.0/24 accept`,
		`forward iifname "at-env1" ip daddr 10.8.0.0/24 drop`,
		// The encrypted side of the VPN VM, to its servers by the uplink only.
		`forward iifname "at-vpne" oifname "at-fwu" ip saddr 10.203.255.2 ip daddr 198.51.100.7 udp dport 51820 accept`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing %q", want)
		}
	}
	// Required with its tunnel down: none of its traffic is forwarded.
	// Local DHCP/DNS replies (including refusal) remain available.
	for _, line := range strings.Split(rules, "\n") {
		if strings.Contains(line, `"at-env2"`) && strings.HasSuffix(line, "accept") && strings.Contains(line, " forward ") {
			t.Errorf("the closed environment passes: %s", line)
		}
	}
	for _, closed := range []*fwvmv1.Plan{nil, {Closed: true, TunnelServers: []*fwvmv1.Server{{Endpoint: "198.51.100.7:51820", Source: "10.203.255.2"}}}} {
		r := g.Rules(closed)
		if strings.Contains(r, "forward iifname") && strings.Contains(r, " accept") && strings.Contains(r, "oifname \"at-fwu\" accept") || strings.Contains(r, "198.51.100.7") {
			t.Errorf("the closed gate lets something through:\n%s", r)
		}
	}
}

func TestFirewallDNSOutputClosedDuringRouting(t *testing.T) {
	for _, uplink := range []string{"", "at-fwu"} {
		g := &Gate{Uplink: uplink}
		for _, p := range []*fwvmv1.Plan{nil, {Closed: true}, plan()} {
			rules := g.Rules(p)
			blocked := strings.Contains(rules, "output meta l4proto { tcp, udp } th dport 53 drop")
			if want := uplink != "" && (p == nil || p.Closed); blocked != want {
				t.Fatalf("uplink %q, plan %v: DNS output blocked=%v, want %v", uplink, p, blocked, want)
			}
			if uplink == "" && strings.Contains(rules, "hook output") {
				t.Fatal("host DNS affected by firewall VM closure")
			}
		}
	}
}

func TestRoute(t *testing.T) {
	var commands []string
	g := &Gate{Links: Indices(3), Run: func(_ context.Context, path, _ string, args ...string) (string, error) {
		commands = append(commands, strings.Join(args, " "))
		return "", nil
	}}
	if err := g.Route(context.Background(), plan()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"route add throw default table 26000 metric 32760",
		"route replace 10.8.0.0/24 via 10.203.254.2 dev at-vpnc table 26001",
		"route add unreachable default table 26002 metric 32760",
		"rule add priority 16099 oif at-vpnc lookup 26099",
	} {
		if !slices.Contains(commands, want) {
			t.Errorf("missing %q in %v", want, commands)
		}
	}
}

func TestPlanRoute(t *testing.T) {
	p := plan()
	p.Resolvers = []string{"192.0.2.53"}
	p.Environments[1].Dns = []*fwvmv1.DnsRoute{{Domain: "example.org", Server: "10.9.0.1", Source: "10.203.254.16"}, {Domain: "corp.test", Server: "10.8.0.1", Shut: true, Source: "10.203.254.17"}}
	current := func() *fwvmv1.Plan { return p }
	for _, c := range []struct {
		index           int
		name, want, dev string
	}{
		{0, "www.wikipedia.org", "192.0.2.53", ""},
		{1, "intranet.Example.org", "10.9.0.1", "at-vpnc"},
		{1, "www.wikipedia.org", "192.0.2.53", ""},
		{1, "git.corp.test", "", ""}, // its tunnel is down
		{2, "www.wikipedia.org", "", ""},
		{5, "www.wikipedia.org", "", ""}, // unknown to the plan
	} {
		if u := PlanRoute(current, c.index)(c.name); u.Address != c.want || u.Device != c.dev {
			t.Errorf("%d %s: %v", c.index, c.name, u)
		}
	}
	p.Closed = true
	if u := PlanRoute(current, 0)("www.wikipedia.org"); u.Address != "" {
		t.Error("the closed plan routes a name")
	}
}

func TestLocalNetwork(t *testing.T) {
	g := &Gate{Links: Indices(2), Uplink: "at-fwu"}
	p := plan()
	p.Environments[0].Local, p.Environments[0].Network = true, "192.168.1.0/24"
	rules := g.Rules(p)
	// Of the private addresses, those of the network the computer is on
	// alone.
	only := `forward iifname "at-env0" ip daddr ` + Private + ` ip daddr != 192.168.1.0/24 drop`
	if drop := strings.Index(rules, only); drop < 0 || drop > strings.Index(rules, `forward iifname "at-env0" oifname "at-fwu" accept`) ||
		strings.Contains(rules, `forward iifname "at-env0" ip daddr `+Private+` drop`) {
		t.Errorf("environment 0 not kept to the network of the computer:\n%s", rules)
	}
	// Environment 1 reaches its tunnel, a private network, but not the local
	// network.
	local := strings.Index(rules, `forward iifname "at-env1" ip daddr { 10.0.0.0/8`)
	tunnel := strings.Index(rules, `forward iifname "at-env1" oifname "at-vpnc" ip daddr 10.9.0.0/24 accept`)
	if local < 0 || tunnel < 0 || tunnel > local {
		t.Errorf("environment 1: tunnel at %d, local network refused at %d", tunnel, local)
	}
	// None that fits: closed.
	p.Environments[0].Network = ""
	if !strings.Contains(g.Rules(p), `forward iifname "at-env0" ip daddr `+Private+` drop`) {
		t.Error("environment 0 reaches private addresses on an unknown network")
	}
}

// The computer, required and closed while its tunnel is down, still asks
// the names of the servers of its tunnels and the time, outside them.
func TestDirectExceptions(t *testing.T) {
	p := plan()
	p.Resolvers = []string{"192.0.2.53"}
	p.Environments[2].Dns = []*fwvmv1.DnsRoute{{Domain: "vpn.example.org", Direct: true}, {Domain: ".", Server: "10.9.0.1", Shut: true, Source: "10.203.254.16"}}
	p.Environments[2].Direct = []string{"192.0.2.123:123"}
	current := func() *fwvmv1.Plan { return p }
	if u := PlanRoute(current, 2)("VPN.example.org"); u.Address != "192.0.2.53" || u.Device != "" || !u.Bootstrap {
		t.Errorf("server of the tunnel: %v", u)
	}
	for _, name := range []string{"www.wikipedia.org", "data.vpn.example.org", "vpn.example.org.attacker.test", "notvpn.example.org"} {
		if u := PlanRoute(current, 2)(name); u.Address != "" {
			t.Errorf("other name %s of a closed environment: %v", name, u)
		}
	}
	g := &Gate{Links: Indices(3), Uplink: "at-fwu"}
	rules := g.Rules(p)
	for _, want := range []string{
		`forward iifname "at-env2" oifname "at-fwu" ip daddr 192.0.2.123 udp dport 123 accept`,
		`forward iifname "at-fwu" oifname "at-env2" ip saddr 192.0.2.123 ip daddr 10.203.2.2 udp sport 123 ct state established accept`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %s in\n%s", want, rules)
		}
	}
	p.Closed = true
	if u := PlanRoute(current, 2)("vpn.example.org"); u.Address != "" || strings.Contains(g.Rules(p), "udp dport 123") {
		t.Error("the closed plan lets the exceptions through")
	}
}

// The captive portal VM reaches the web alone, and the local network.
func TestWebOnly(t *testing.T) {
	p := plan()
	p.Environments = append(p.Environments, &fwvmv1.Environment{Index: 3, Web: true, Local: true, Network: "172.16.51.0/24"})
	rules := (&Gate{Links: Indices(4), Uplink: "at-fwu"}).Rules(p)
	for _, want := range []string{
		`forward iifname "at-env3" meta l4proto != tcp drop`,
		`forward iifname "at-env3" ip daddr != 172.16.51.0/24 tcp dport != { 80, 443 } drop`,
		`forward iifname "at-env3" oifname "at-fwu" accept`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %s in\n%s", want, rules)
		}
	}
	if strings.Contains(rules, `forward iifname "at-env0" ip daddr != 172.16.51.0/24`) {
		t.Error("an environment kept to the web")
	}
	// The web everywhere, the local network included.
	if strings.Contains(rules, `forward iifname "at-env3" ip daddr `+Private) {
		t.Error("a page of the local network refused to the captive portal VM")
	}
	// No network that fits: 80 and 443 alone, everywhere.
	p.Environments[len(p.Environments)-1].Network = ""
	rules = (&Gate{Links: Indices(4), Uplink: "at-fwu"}).Rules(p)
	if !strings.Contains(rules, `forward iifname "at-env3" tcp dport != { 80, 443 } drop`) {
		t.Errorf("no limit in\n%s", rules)
	}
}

// At the office, the internal destinations go directly by the network,
// even for an environment required, and the computer reaches the pages of
// presence alone outside its tunnels (ARCHITECTURE.md 9.2).
func TestInternal(t *testing.T) {
	p := plan()
	p.Environments[2].Closed = false
	p.Environments[2].Internal = []string{"10.20.0.0/16"}
	p.Environments[2].Probes = []string{"10.20.0.10:443"}
	p.Environments[2].Dns = []*fwvmv1.DnsRoute{{Domain: ".", Server: "10.20.0.53", Internal: true}}
	g := &Gate{Links: Indices(3), Uplink: "at-fwu"}
	rules := g.Rules(p)
	for _, want := range []string{
		`forward iifname "at-env2" oifname "at-fwu" ip daddr 10.20.0.0/16 accept`,
		`forward iifname "at-fwu" oifname "at-env2" ip saddr 10.20.0.0/16 ip daddr 10.203.2.2 ct state established,related accept`,
		`forward iifname "at-env2" oifname "at-fwu" ip daddr 10.20.0.10 tcp dport 443 accept`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %s in\n%s", want, rules)
		}
	}
	var commands []string
	g.Run = func(_ context.Context, path, _ string, args ...string) (string, error) {
		commands = append(commands, strings.Join(args, " "))
		return "", nil
	}
	if err := g.Route(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"route replace throw 10.20.0.0/16 table 26002", "route replace throw 10.20.0.10/32 table 26002"} {
		if !slices.Contains(commands, want) {
			t.Errorf("no %s in %v", want, commands)
		}
	}
	current := func() *fwvmv1.Plan { return p }
	if u := PlanRoute(current, 2)("intranet.example"); u.Address != "10.20.0.53" || u.Device != "" {
		t.Errorf("names at the office: %v", u)
	}
}

// Two tunnels of IKEv2 to one server and one of WireGuard to another: each
// address of the encrypted side reaches the server of its tunnel only, and
// only the answers to it come back.
func TestServersBySource(t *testing.T) {
	g := &Gate{Links: Indices(1), Uplink: "at-fwu"}
	rules := g.Rules(&fwvmv1.Plan{TunnelServers: []*fwvmv1.Server{
		{Endpoint: "198.51.100.7:500", Source: "10.203.255.16"}, {Endpoint: "198.51.100.7:4500", Source: "10.203.255.16"},
		{Endpoint: "198.51.100.7:4500", Source: "10.203.255.17"}, {Endpoint: "198.51.100.8:51820", Source: "10.203.255.2"}}})
	for _, want := range []string{
		`forward iifname "at-vpne" oifname "at-fwu" ip saddr 10.203.255.16 ip daddr 198.51.100.7 udp dport 500 accept`,
		`forward iifname "at-vpne" oifname "at-fwu" ip saddr 10.203.255.17 ip daddr 198.51.100.7 udp dport 4500 accept`,
		`forward iifname "at-vpne" oifname "at-fwu" ip saddr 10.203.255.2 ip daddr 198.51.100.8 udp dport 51820 accept`,
		`forward oifname "at-vpne" ip daddr 10.203.255.17 ct state established,related accept`,
		`postrouting oifname "at-fwu" ip saddr 10.203.255.17 masquerade`,
	} {
		if strings.Count(rules, want+"\n") != 1 {
			t.Errorf("not once: %s", want)
		}
	}
	for _, bad := range []string{"ip saddr 10.203.255.2 ip daddr 198.51.100.7", "ip saddr 10.203.255.16 ip daddr 198.51.100.8", "10.203.255.18"} {
		if strings.Contains(rules, bad) {
			t.Errorf("opened: %s", bad)
		}
	}
	if n := strings.Count(rules, `forward iifname "at-vpne" oifname`); n != 4 {
		t.Errorf("%d openings from the VPN VM", n)
	}
	if closed := g.Rules(&fwvmv1.Plan{Closed: true, TunnelServers: []*fwvmv1.Server{{Endpoint: "198.51.100.7:500", Source: "10.203.255.16"}}}); strings.Contains(closed, "10.203.255.16") {
		t.Error("a closed plan opens a server")
	}
}

func TestTimeRules(t *testing.T) {
	g := &Gate{Links: Indices(3), Uplink: "at-fwu"}
	before, after := plan(), plan()
	after.Environments[2].Nts = []string{"192.0.2.15"}
	if g.SameRouting(before, after) {
		t.Fatal("route change ignored")
	}
	rules := g.Rules(after)
	for _, port := range []string{"tcp dport 4460", "udp dport 123"} {
		if !strings.Contains(rules, `iifname "at-env2" oifname "at-fwu" ip daddr 192.0.2.15 `+port+" accept") {
			t.Fatal(rules)
		}
	}
	after.Closed = true
	if strings.Contains(g.Rules(after), "192.0.2.15") {
		t.Fatal("time allowed when the plan is closed")
	}
}
