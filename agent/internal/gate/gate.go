// Package gate applies the plan of the firewall of the environments
// (fwvmv1.Plan, ARCHITECTURE.md 11.6.3): the routing of each environment
// and the rules of nftables, which osixia-atoll-agent decides. It runs in the
// firewall VM only, never on the host (ARCHITECTURE.md 11.6.5). The
// tunnels are in the VPN VM, beyond the clear side.
package gate

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/vpnvm"
)

// Tap is the link of the environment index, Gateway the address of the
// firewall on it and Guest that of the environment.
func Tap(index int) string     { return fmt.Sprintf("at-env%d", index) }
func Gateway(index int) string { return fmt.Sprintf("10.203.%d.1", index) }
func Guest(index int) string   { return fmt.Sprintf("10.203.%d.2", index) }

// Routing tables and rules: one table per environment, from envTable, and
// dnsTable for what the firewall itself sends by the clear side, the
// questions to the DNS of the tunnels.
const (
	envTable = 26000
	envRule  = 16000
	dnsTable = "26099"
	dnsRule  = "16099"
)

// Private are the addresses of local networks, of which an environment
// reaches those of the network the computer is on alone, if it may reach the
// local network, and no other: private, shared, link
// local and multicast, and the range of the network VM toward tayga, whose
// addresses lead to the resolvers of a network that offers only IPv6
// (ARCHITECTURE.md 11.6.3).
const Private = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 224.0.0.0/4, 192.0.0.0/24 }"

// Run runs a command with input as its standard input.
type Run func(ctx context.Context, path, input string, args ...string) (string, error)

// Gate applies plans to the links of the environments of index Links,
// stable, with holes where an islet was removed (envlist).
type Gate struct {
	Links []int
	Run   Run
	// Uplink, when set, is the only interface the environments leave by,
	// masked behind its address; otherwise any but the clear side.
	Uplink string
}

func (g *Gate) ip(ctx context.Context, args ...string) error {
	_, err := g.Run(ctx, "/usr/sbin/ip", "", args...)
	return err
}

// Close applies the closed plan: nothing passes. It is atomic, and
// precedes every change of the routing.
func (g *Gate) Close(ctx context.Context) error {
	_, err := g.Run(ctx, "/usr/sbin/nft", g.Rules(nil), "-f", "-")
	return err
}

// Apply routes each environment as plan says, then opens what it allows;
// the gate stays closed if any step fails.
func (g *Gate) Apply(ctx context.Context, plan *fwvmv1.Plan) error {
	if err := g.Close(ctx); err != nil {
		return err
	}
	if err := g.Route(ctx, plan); err != nil {
		return err
	}
	return g.Open(ctx, plan)
}

// Open replaces only the packet rules in one nftables transaction. It is
// safe without a prior closure only when the caller has verified that the
// plan widens the previous one and that its routing is unchanged.
func (g *Gate) Open(ctx context.Context, plan *fwvmv1.Plan) error {
	_, err := g.Run(ctx, "/usr/sbin/nft", g.Rules(plan), "-f", "-")
	return err
}

// SameRouting conservatively compares every field used by Route. Moving a
// prefix from Shut to Open changes permission, not its route. Different
// routes still require the closed transition, even for a widening plan.
func (g *Gate) SameRouting(former, next *fwvmv1.Plan) bool {
	prefixes := func(e *fwvmv1.Environment) []string {
		p := append(slices.Clone(e.Open), e.Shut...)
		slices.Sort(p)
		return slices.Compact(p)
	}
	for _, i := range g.Links {
		f, n := environment(former, i), environment(next, i)
		if f == nil || n == nil {
			if f != n {
				return false
			}
			continue
		}
		if f.Required != n.Required || !slices.Equal(prefixes(f), prefixes(n)) ||
			!slices.Equal(f.Internal, n.Internal) || !slices.Equal(f.Direct, n.Direct) || !slices.Equal(f.Probes, n.Probes) || !slices.Equal(f.Nts, n.Nts) {
			return false
		}
	}
	return true
}

// Unroute removes the routing of the names toward the VPN VM, once the
// tunnels are no longer its own; the tables of the environments are those
// of the computer again at its next Apply.
func (g *Gate) Unroute(ctx context.Context) error {
	_ = g.ip(ctx, "rule", "del", "priority", dnsRule)
	return g.ip(ctx, "route", "flush", "table", dnsTable)
}

// Route gives each environment its table: the destinations of its tunnels
// toward the VPN VM, up or not, the rules opening those of the tunnels up
// only, so that a handshake needs no new route; then, unless it is
// required, the default routing. No route falls through to the outside
// when a tunnel goes down.
func (g *Gate) Route(ctx context.Context, plan *fwvmv1.Plan) error {
	_ = g.ip(ctx, "rule", "del", "priority", dnsRule)
	if err := g.ip(ctx, "rule", "add", "priority", dnsRule, "oif", vpnvm.ClearTap, "lookup", dnsTable); err != nil {
		return err
	}
	_ = g.ip(ctx, "route", "flush", "table", dnsTable)
	if err := g.ip(ctx, "route", "add", "default", "via", vpnvm.ClearVM, "dev", vpnvm.ClearTap, "table", dnsTable); err != nil {
		return err
	}
	for _, i := range g.Links {
		table, priority := strconv.Itoa(envTable+i), strconv.Itoa(envRule+i)
		_ = g.ip(ctx, "rule", "del", "priority", priority)
		if err := g.ip(ctx, "rule", "add", "priority", priority, "iif", Tap(i), "lookup", table); err != nil {
			return err
		}
		_ = g.ip(ctx, "route", "flush", "table", table)
		e := environment(plan, i)
		def := "throw"
		if e == nil || e.Required {
			def = "unreachable"
		}
		if err := g.ip(ctx, "route", "add", def, "default", "table", table, "metric", "32760"); err != nil {
			return err
		}
		if e == nil {
			continue
		}
		for _, p := range append(e.Open, e.Shut...) {
			if err := g.ip(ctx, "route", "replace", p, "via", vpnvm.ClearVM, "dev", vpnvm.ClearTap, "table", table); err != nil {
				return err
			}
		}
		// Its internal destinations, and what it reaches outside its tunnels
		// even when required (the time servers, the pages of presence), go
		// by the default routing, toward the network; the rules open them.
		internal := slices.Clone(e.Internal)
		for _, addr := range e.Nts {
			internal = append(internal, addr+"/32")
		}
		for _, d := range append(slices.Clone(e.Direct), e.Probes...) {
			if a, err := netip.ParseAddrPort(d); err == nil {
				internal = append(internal, netip.PrefixFrom(a.Addr(), 32).String())
			}
		}
		for _, p := range internal {
			if err := g.ip(ctx, "route", "replace", "throw", p, "table", table); err != nil {
				return err
			}
		}
	}
	return nil
}

// environment is the plan of the environment index, nil if the plan does
// not name it.
func environment(plan *fwvmv1.Plan, index int) *fwvmv1.Environment {
	if plan == nil {
		return nil
	}
	for _, e := range plan.Environments {
		if int(e.Index) == index {
			return e
		}
	}
	return nil
}

// Rules is the ruleset of nftables for plan; a nil or closed plan lets
// nothing of the environments, nor of the VPN VM, through.
func (g *Gate) Rules(plan *fwvmv1.Plan) string {
	closed := plan == nil || plan.Closed
	var b strings.Builder
	b.WriteString("add table inet osixia-atoll\nflush table inet osixia-atoll\n")
	b.WriteString("add chain inet osixia-atoll input { type filter hook input priority -10; policy accept; }\n")
	b.WriteString("add chain inet osixia-atoll forward { type filter hook forward priority -10; policy accept; }\n")
	b.WriteString("add chain inet osixia-atoll prerouting { type nat hook prerouting priority dstnat; policy accept; }\n")
	b.WriteString("add chain inet osixia-atoll postrouting { type nat hook postrouting priority srcnat; policy accept; }\n")
	rule := func(format string, args ...any) { fmt.Fprintf(&b, "add rule inet osixia-atoll "+format+"\n", args...) }
	// In the firewall VM, upstream DNS is local output, not forwarded
	// traffic. Keep it closed at the kernel too while the routes change.
	if g.Uplink != "" {
		b.WriteString("add chain inet osixia-atoll output { type filter hook output priority -10; policy accept; }\n")
		if closed {
			rule("output meta l4proto { tcp, udp } th dport 53 drop")
		}
		b.WriteString(g.workerOutput(plan))
	}
	clear := vpnvm.ClearTap
	for _, i := range g.Links {
		tap, guest, gw := Tap(i), Guest(i), Gateway(i)
		rule("input iifname %q udp sport 68 udp dport 67 accept", tap)
		rule("input iifname %q ip saddr %s ip daddr %s meta l4proto { tcp, udp } th dport 53 accept", tap, guest, gw)
		rule("input iifname %q drop", tap)
		rule("prerouting iifname %q meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 dnat ip to %s", tap, gw)
		rule("forward iifname %q ip saddr != %s drop", tap, guest)
		rule("forward iifname %q meta nfproto ipv6 drop", tap)
		rule("forward iifname %q ip daddr 10.203.0.0/16 drop", tap)
		e := environment(plan, i)
		// The captive portal VM: the web alone, besides its DHCP and DNS. A
		// portal on the network in use often listens on a port of its own,
		// such as 8004: any TCP port there.
		if e != nil && e.Web {
			rule("forward iifname %q meta l4proto != tcp drop", tap)
			if e.Network != "" {
				rule("forward iifname %q ip daddr != %s tcp dport != { 80, 443 } drop", tap, e.Network)
			} else {
				rule("forward iifname %q tcp dport != { 80, 443 } drop", tap)
			}
		}
		// What it reaches outside its tunnels even when required or closed,
		// such as the time servers of the computer: those alone, by UDP.
		if !closed && e != nil && g.Uplink != "" {
			// NTS key establishment and authenticated time for the computer.
			for _, addr := range e.Nts {
				rule("forward iifname %q oifname %q ip daddr %s tcp dport 4460 accept", tap, g.Uplink, addr)
				rule("forward iifname %q oifname %q ip saddr %s ip daddr %s tcp sport 4460 ct state established accept", g.Uplink, tap, addr, guest)
				rule("forward iifname %q oifname %q ip daddr %s udp dport 123 accept", tap, g.Uplink, addr)
				rule("forward iifname %q oifname %q ip saddr %s ip daddr %s udp sport 123 ct state established accept", g.Uplink, tap, addr, guest)
			}
			for _, d := range e.Direct {
				if a, err := netip.ParseAddrPort(d); err == nil {
					rule("forward iifname %q oifname %q ip daddr %s udp dport %d accept", tap, g.Uplink, a.Addr(), a.Port())
					rule("forward iifname %q oifname %q ip saddr %s ip daddr %s udp sport %d ct state established accept", g.Uplink, tap, a.Addr(), guest, a.Port())
				}
			}
			// The pages that prove the computer is on the network of an
			// organisation: those alone, by TCP.
			for _, d := range e.Probes {
				if a, err := netip.ParseAddrPort(d); err == nil {
					rule("forward iifname %q oifname %q ip daddr %s tcp dport %d accept", tap, g.Uplink, a.Addr(), a.Port())
					rule("forward iifname %q oifname %q ip saddr %s ip daddr %s tcp sport %d ct state established accept", g.Uplink, tap, a.Addr(), guest, a.Port())
				}
			}
		}
		if !closed && e != nil && !e.Closed {
			// Its internal destinations, directly by the network: the computer
			// is proved on the network they lead to (ARCHITECTURE.md 9.2).
			if g.Uplink != "" {
				for _, p := range e.Internal {
					rule("forward iifname %q oifname %q ip daddr %s accept", tap, g.Uplink, p)
					rule("forward iifname %q oifname %q ip saddr %s ip daddr %s ct state established,related accept", g.Uplink, tap, p, guest)
				}
			}
			for _, p := range e.Open {
				rule("forward iifname %q oifname %q ip daddr %s accept", tap, clear, p)
				rule("forward iifname %q oifname %q ip saddr %s ip daddr %s ct state established,related accept", clear, tap, p, guest)
			}
			for _, p := range append(e.Open, e.Shut...) {
				rule("forward iifname %q ip daddr %s drop", tap, p)
			}
			if !e.Required {
				rule("forward oifname %q iifname %q drop", tap, clear)
				for _, p := range append(e.Open, e.Shut...) {
					rule("forward oifname %q ip saddr %s drop", tap, p)
				}
				// Outside its tunnels, the Internet only, unless it may
				// reach the local network: its printers, storage and box,
				// on the network the computer is on alone, never another
				// private address behind it. The captive portal VM, kept to
				// the web above, goes to the web everywhere.
				switch {
				case e.Local && e.Web:
				case e.Local && e.Network != "":
					rule("forward iifname %q ip daddr %s ip daddr != %s drop", tap, Private, e.Network)
				default:
					rule("forward iifname %q ip daddr %s drop", tap, Private)
				}
				if g.Uplink != "" {
					rule("forward oifname %q iifname %q ip daddr %s ct state established,related accept", tap, g.Uplink, guest)
					rule("forward iifname %q oifname %q accept", tap, g.Uplink)
				} else {
					rule("forward oifname %q ip daddr %s ct state established,related accept", tap, guest)
					rule("forward iifname %q oifname %q drop", tap, clear)
					rule("forward iifname %q accept", tap)
				}
			}
		}
		rule("forward oifname %q drop", tap)
		rule("forward iifname %q drop", tap)
		// The VPN VM chooses the tunnels of an environment by its address,
		// and masks it itself behind the address of the tunnel.
		if g.Uplink != "" {
			rule("postrouting oifname %q ip saddr %s masquerade", g.Uplink, guest)
		} else {
			rule("postrouting oifname != %q ip saddr %s masquerade", clear, guest)
		}
	}
	// The VPN VM: on its clear side, the firewall only takes the answers to
	// its own questions, to the DNS of the tunnels; its encrypted side
	// reaches the servers of its tunnels only, each from the address of its
	// tunnel, masked. This bounds its
	// destinations; a compromised VPN VM can still put clear data in that
	// allowed UDP traffic (security review R5).
	if !closed {
		out := ""
		if g.Uplink != "" {
			out = fmt.Sprintf("oifname %q ", g.Uplink)
		}
		rule("input iifname %q ct state established,related accept", clear)
		var sources []string
		for _, s := range plan.TunnelServers {
			server, err1 := netip.ParseAddrPort(s.Endpoint)
			source, err2 := netip.ParseAddr(s.Source)
			if err1 != nil || err2 != nil {
				continue
			}
			rule("forward iifname %q %sip saddr %s ip daddr %s udp dport %d accept", vpnvm.EncryptedTap, out, source, server.Addr(), server.Port())
			if !slices.Contains(sources, source.String()) {
				sources = append(sources, source.String())
			}
		}
		for _, source := range sources {
			rule("forward oifname %q ip daddr %s ct state established,related accept", vpnvm.EncryptedTap, source)
			rule("postrouting %sip saddr %s masquerade", out, source)
		}
	}
	// Unknown or stale links stay closed, even when the environments change.
	for _, prefix := range []string{"at-env*", "at-vpn*"} {
		rule("input iifname %q drop", prefix)
		rule("forward iifname %q drop", prefix)
		rule("forward oifname %q drop", prefix)
	}
	return b.String()
}

// Indices gives the indices 0 to n-1, the links of n environments without
// hole.
func Indices(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}
