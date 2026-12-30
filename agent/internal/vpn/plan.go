package vpn

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/agent/internal/fwvm"
	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/gate"
	"github.com/osixia/atoll/agent/internal/netvm"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// natT is the port of IKEv2 through NAT (RFC 3948).
const natT = 4500

// Plan is what the firewall applies for vpns, as osixia-atoll-agent decides it,
// without any key: nil vpns close everything, a closed plan. A connection
// reaches its destinations while the environment uses it and its tunnel is
// up (Routes). An environment kept within its tunnels (tunnels only) never
// asks the resolvers of the host for its names, and is closed while one it
// cannot turn off is down.
func (l *Linux) Plan(vpns []*agentv1.Vpn) *fwvmv1.Plan {
	if vpns == nil {
		return &fwvmv1.Plan{Closed: true}
	}
	// At the office by a presence withdrawn since: everything closed until
	// the connections follow, at the refresh its withdrawal asked for.
	proven := l.presence.proven()
	p := &fwvmv1.Plan{}
	var until time.Time
	for _, v := range vpns {
		if v.Link != "internal" {
			continue
		}
		at, ok := proven.until[v.Id]
		if !ok {
			return &fwvmv1.Plan{Closed: true}
		}
		if p.Presence == 0 || at.Before(until) {
			p.Presence, until = proven.number, at
		}
	}
	if p.Presence != 0 {
		p.PresenceMs = uint32(max(time.Until(until), 0) / time.Millisecond)
	}
	for i, env := range l.all() {
		if env == "" {
			continue
		}
		only := l.only[env]
		e := &fwvmv1.Environment{Index: uint32(i), Local: l.local[env], Closed: l.kept(env) || l.cut[env], Required: only}
		if e.Local {
			e.Network = l.LocalNetwork()
		}
		// The names of its connections first, those of everything last.
		var all []*fwvmv1.DnsRoute
		for _, v := range ForEnvironment(vpns, env) {
			active, up := Active(v, env), Up(v)
			if only && Required(v, env) && !up {
				e.Closed = true
			}
			open, shut := Routes(v, env)
			internal := v.Link == "internal"
			for _, prefix := range open {
				if !internal {
					e.Open = append(e.Open, prefix.String())
					continue
				}
				// At the office, its destinations directly by the network of
				// the organisation, whatever they are, all for a connection
				// that carries everything (ARCHITECTURE.md 9.2); neither the
				// addresses of a link alone nor multicast, refused.
				if fwvm.Internal(prefix) {
					e.Internal = append(e.Internal, prefix.String())
				} else {
					e.Shut = append(e.Shut, prefix.String())
				}
			}
			for _, prefix := range shut {
				e.Shut = append(e.Shut, prefix.String())
			}
			server, ok := dnsServer(v)
			if !ok {
				// No server to ask: its domains are answered nowhere rather
				// than asked elsewhere.
				for _, d := range v.DnsDomains {
					e.Dns = append(e.Dns, &fwvmv1.DnsRoute{Domain: d, Shut: true})
				}
				continue
			}
			// At the office, its DNS directly, one of its destinations; its
			// names refused otherwise.
			direct := internal && fwvm.Internal(netip.PrefixFrom(server, 32))
			blocked := internal && !direct
			// Its domains stay its own even turned off: never asked
			// elsewhere.
			for _, d := range v.DnsDomains {
				e.Dns = append(e.Dns, &fwvmv1.DnsRoute{Domain: d, Server: server.String(), Shut: !active || !up || blocked, Internal: direct, Source: l.source(v.Id, direct)})
			}
			if AllNames(v, env, only) {
				all = append(all, &fwvmv1.DnsRoute{Domain: ".", Server: server.String(), Shut: !up || blocked, Internal: direct, Source: l.source(v.Id, direct)})
			}
		}
		e.Dns = append(e.Dns, all...)
		// More names than a plan holds: this environment alone closes, the
		// firewall VM would refuse the plan of all of them.
		if len(e.Dns) > fwvm.MaxRoutes {
			e.Closed, e.Dns = true, nil
		}
		if env == HostEnvironment {
			l.exceptions(e, vpns, proven.resolvers)
		}
		p.Environments = append(p.Environments, e)
	}
	// The captive portal VM: the web, the local network included, where
	// portals often are, any port on the network in use, never a tunnel, even
	// for a computer or environments that require one.
	// Closed while the policy keeps its page from opening: nothing passes,
	// whatever the interface starts.
	if l.Portal && l.cut[PortalEnvironment] {
		p.Environments = append(p.Environments, &fwvmv1.Environment{Index: fwvm.PortalIndex, Closed: true})
	} else if l.Portal {
		e := &fwvmv1.Environment{Index: fwvm.PortalIndex, Web: true, Local: true}
		e.Network = l.LocalNetwork()
		p.Environments = append(p.Environments, e)
	}
	for _, v := range vpns {
		// Only the tunnels mounted: not those of the connections at the
		// office.
		if t := l.tunnels[v.Id]; t != nil && l.applied[v.Id] == "" {
			// From the address of its tunnel, for IKEv2, which reaches its
			// server only.
			source := vpnvm.EncryptedVM
			if t.Kind == vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2 {
				source = t.LocalAddress
			}
			p.TunnelServers = append(p.TunnelServers, &fwvmv1.Server{Endpoint: t.Endpoint, Source: source})
			// IKEv2 begins on the port of the server, then goes on in UDP
			// on 4500, NAT-T being forced (osixia-atoll-vpnvm-agent ikev2.go): that
			// port of the same server too, nothing more.
			if server, err := netip.ParseAddrPort(t.Endpoint); err == nil && t.Kind == vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2 && server.Port() != natT {
				p.TunnelServers = append(p.TunnelServers, &fwvmv1.Server{Endpoint: netip.AddrPortFrom(server.Addr(), natT).String(), Source: source})
			}
		}
	}
	if l.Upstream != nil {
		p.Resolvers, _ = l.Upstream()
	} else {
		p.Resolvers = upstreamResolvers()
	}
	return p
}

// dnsServer is the server v answers its names by, the first in IPv4, the
// firewall VM having no IPv6.
func dnsServer(v *agentv1.Vpn) (netip.Addr, bool) {
	for _, d := range v.Dns {
		if server, err := netip.ParseAddr(d); err == nil && server.Is4() {
			return server, true
		}
	}
	return netip.Addr{}, false
}

// LocalNetwork is the network the computer is on, whose devices the
// environments that may reach the local network reach (ARCHITECTURE.md
// 11.6.3); empty while unknown, or when it is not one that fits.
func (l *Linux) LocalNetwork() string {
	if l.UplinkAddress == nil {
		return ""
	}
	return fwvm.LocalNetwork(l.UplinkAddress())
}

// PortalEnvironment names the captive portal VM among the taps given to
// the interface: never an identifier of an environment.
const PortalEnvironment = "_portal"

// HostEnvironment is the computer itself among the environments that use
// the tunnels, behind the firewall VM (Linux.NetworkVM): never an identifier of an environment.
const HostEnvironment = "_host"

// all are the environments of the plan, by index, "" for a free one: the
// computer at its own index, behind the firewall VM.
func (l *Linux) all() []string {
	if l.NetworkVM {
		all := make([]string, fwvm.HostIndex+1)
		copy(all, l.Environments)
		all[fwvm.HostIndex] = HostEnvironment
		return all
	}
	return l.Environments
}

// exceptions are what the computer reaches outside its tunnels, even when
// it requires one that is down: the names of the servers of the tunnels,
// which it resolves for the VPN VM, and the time, without which the
// certificates fail and the servers refuse the handshake (ARCHITECTURE.md
// 11.6.3). On the ISO chrony authenticates time even outside the tunnels.
func (l *Linux) exceptions(e *fwvmv1.Environment, vpns []*agentv1.Vpn, resolvers map[string]string) {
	names := map[string]bool{}
	for _, v := range vpns {
		if host, _, err := net.SplitHostPort(v.Endpoint); err == nil {
			names[host] = true
		}
	}
	for _, n := range l.clock.names {
		names[n] = true
	}
	// Sorted: the same plan is not given again under a new generation.
	var direct []*fwvmv1.DnsRoute
	for _, n := range slices.Sorted(maps.Keys(names)) {
		if _, err := netip.ParseAddr(n); err != nil && gate.ValidDomain(n) && len(n) <= 253 && len(direct)+len(e.Dns) < fwvm.MaxRoutes {
			direct = append(direct, &fwvmv1.DnsRoute{Domain: n, Direct: true})
		}
	}
	// First, before the routes of the tunnels.
	e.Dns = append(direct, e.Dns...)
	for _, a := range l.clock.addresses {
		if l.TimeServers != nil {
			e.Nts = append(e.Nts, a.String())
		} else {
			e.Direct = append(e.Direct, netip.AddrPortFrom(a, 123).String())
		}
	}
	// At the office only, the DNS of the connections whose page has a name,
	// which osixia-atoll-agent asks directly to follow a server moved.
	// Those of the connections at the office in this plan only.
	open := map[string]bool{}
	for _, v := range vpns {
		if r := resolvers[v.Id]; r != "" && v.Link == "internal" {
			open[r] = true
		}
	}
	for _, r := range slices.Sorted(maps.Keys(open)) {
		if len(e.Direct) < 8 {
			e.Direct = append(e.Direct, r)
		}
	}
	// The pages that prove the presence at the office, which osixia-atoll-agent
	// asks itself; sorted, for the same plan.
	e.Probes = slices.Sorted(maps.Keys(l.probeAddresses(vpns)))
}

// uplinkRules are the rules of the host when the firewall VM filters the
// environments: the host only routes its uplink toward the cards, masked,
// never back to a link of an environment or of a system VM, and takes
// nothing from it itself; open, unless the gate is closed. With the network
// VM, the uplink is joined to it, the host routes nothing and, behind the
// firewall VM, takes only the answers to its own traffic from its link to
// that VM.
//
// Behind the firewall VM, the host also sends and takes nothing but by that
// link, whatever its routes say: a second barrier against a route or a card
// nobody expected, IPv6 included, which holds while the agent is stopped and
// goes with the next rules without it. Its chains keep the policy accept, which
// flushing the table does not change: the last rules drop. extraLinks are
// the other links it may use, for development only.
func uplinkRules(open, networkVM bool, extraLinks []string) string {
	var b strings.Builder
	b.WriteString("add table inet osixia-atoll\nflush table inet osixia-atoll\n")
	b.WriteString("add chain inet osixia-atoll input { type filter hook input priority -10; policy accept; }\n")
	b.WriteString("add chain inet osixia-atoll forward { type filter hook forward priority -10; policy accept; }\n")
	b.WriteString("add chain inet osixia-atoll output { type filter hook output priority -10; policy accept; }\n")
	b.WriteString("add chain inet osixia-atoll postrouting { type nat hook postrouting priority srcnat; policy accept; }\n")
	rule := func(format string, args ...any) { fmt.Fprintf(&b, "add rule inet osixia-atoll "+format+"\n", args...) }
	if networkVM {
		rule("input iifname %q ct state established,related accept", fwvm.HostTap)
	} else if open {
		rule("forward iifname %q oifname \"at-*\" drop", fwvm.Uplink)
		rule("forward iifname %q ip saddr %s accept", fwvm.Uplink, fwvm.UplinkVM)
		rule("forward oifname %q ip daddr %s ct state established,related accept", fwvm.Uplink, fwvm.UplinkVM)
		rule("postrouting ip saddr %s masquerade", fwvm.UplinkVM)
	}
	for _, prefix := range []string{"at-env*", "at-vpn*", "at-fw*", "at-nv*", fwvm.PortalTap} {
		rule("input iifname %q drop", prefix)
		rule("forward iifname %q drop", prefix)
		rule("forward oifname %q drop", prefix)
	}
	if networkVM {
		for _, chain := range []string{"input", "output"} {
			rule("%s meta iif lo accept", chain)
			rule("%s meta oif lo accept", chain)
		}
		rule("output oifname %q accept", fwvm.HostTap)
		for _, link := range extraLinks {
			rule("input iifname %q accept", link)
			rule("output oifname %q accept", link)
		}
		for _, chain := range []string{"input", "output"} {
			rule("%s limit rate 1/minute log prefix \"osixia-atoll %s: \"", chain, chain)
			rule("%s drop", chain)
		}
	}
	return b.String()
}

var extraLink = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,14}\*?$`)

// ParseExtraLinks reads links separated by commas, such as docker0,br-*, the
// links of the agent itself excepted.
func ParseExtraLinks(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	links := strings.Split(s, ",")
	for _, link := range links {
		if !extraLink.MatchString(link) || strings.HasPrefix(link, "at-") {
			return nil, fmt.Errorf("link %q", link)
		}
	}
	return links, nil
}

// kept tells whether env is kept from the network by the way the computer
// is connected; kept from one way while that is unknown, without the
// network VM, from both: in doubt, closed.
func (l *Linux) kept(env string) bool {
	if l.Medium != nil {
		switch medium := l.Medium(); medium {
		case netvm.Wired, netvm.WiFi:
			return l.noMedia[medium][env]
		}
	}
	return l.noMedia[netvm.Wired][env] || l.noMedia[netvm.WiFi][env]
}

// SetMedia names the environments kept from the network while the computer
// is connected by cable, or by Wi-Fi.
func (l *Linux) SetMedia(noWired, noWifi []string) {
	l.noMedia = map[string]map[string]bool{netvm.Wired: {}, netvm.WiFi: {}}
	for _, e := range noWired {
		l.noMedia[netvm.Wired][e] = true
	}
	for _, e := range noWifi {
		l.noMedia[netvm.WiFi][e] = true
	}
}

// SetTunnelsOnly names the environments that go nowhere outside their
// tunnels.
func (l *Linux) SetTunnelsOnly(environments []string) {
	l.only = map[string]bool{}
	for _, e := range environments {
		l.only[e] = true
	}
}

// SetLocal names the environments that reach the local network.
func (l *Linux) SetLocal(environments []string) {
	l.local = map[string]bool{}
	for _, e := range environments {
		l.local[e] = true
	}
}

// SetCut names the environments whose network is cut.
func (l *Linux) SetCut(environments []string) {
	l.cut = map[string]bool{}
	for _, e := range environments {
		l.cut[e] = true
	}
}
