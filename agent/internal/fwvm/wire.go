// Package fwvm runs the firewall system VM for osixia-atoll-agent (ARCHITECTURE.md
// 11.6.3): it applies the plan of the firewall that osixia-atoll-agent decides
// (package gate), to the links of the environments and of the VPN VM. The
// VM is not trusted: every message is decoded strictly and validated.
package fwvm

import (
	"errors"
	"fmt"
	"github.com/osixia/atoll/agent/internal/envlist"
	"net/netip"
	"slices"
	"time"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/gate"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	"google.golang.org/protobuf/proto"
)

// Port is the name of the virtio-serial port between the VM and osixia-atoll-agent.
const Port = "net.osixia.atoll.fwvm"

// MaxFrame bounds the frames between the VM and osixia-atoll-agent.
const MaxFrame = 64 << 10

// MaxPlan bounds those that carry a plan, which only osixia-atoll-agent
// sends: every environment at the bounds of Validate fits.
const MaxPlan = 1 << 20

// MaxEnvironments bounds the links of the environments.
const MaxEnvironments = envlist.MaxIndex

// The links of the VM, which it finds by their MAC address and names as the
// host named them before the VM took them over (gate.Tap, vpnvm.ClearTap,
// vpnvm.EncryptedTap), and its uplink to the host, which masks it toward
// the cards until the network VM.
const (
	ClearMAC     = "52:54:00:a7:02:01"
	EncryptedMAC = "52:54:00:a7:02:02"
	UplinkMAC    = "52:54:00:a7:02:03"
	Uplink       = "at-fwu"
	UplinkHost   = "10.203.253.1"
	UplinkVM     = "10.203.253.2"
	LinkBits     = 30
)

// EnvironmentMAC is the MAC address of the link of the environment index.
func EnvironmentMAC(index int) string { return fmt.Sprintf("52:54:00:a7:01:%02x", index) }

// MaxRoutes bounds the routes of the names of an environment.
const MaxRoutes = 32

// Bounds of a plan: MaxPrefixes for each environment, which
// osixia-atoll-agent keeps to before it gives an islet a private network
// (package vpn), a plan over one being refused whole.
const (
	MaxPrefixes  = 64
	maxServers   = 32 // two per tunnel of IKEv2 (vpn.Plan)
	maxResolvers = 4
	maxDirect    = 8
	maxProbes    = 16
)

// Validate checks a plan of the firewall: IPv4 only, the VM having no IPv6.
func Validate(p *fwvmv1.Plan) error {
	if len(p.Environments) > MaxEnvironments || len(p.TunnelServers) > maxServers || len(p.Resolvers) > maxResolvers {
		return errors.New("plan too large")
	}
	if p.Presence == 0 && onSite(p) {
		return errors.New("direct access without presence")
	}
	seen := map[uint32]bool{}
	for _, e := range p.Environments {
		if e.Index >= MaxEnvironments || seen[e.Index] {
			return fmt.Errorf("environment %d", e.Index)
		}
		seen[e.Index] = true
		if e.Network != "" && (!e.Web && !e.Local || LocalNetwork(e.Network) != e.Network) {
			return errors.New("local network")
		}
		if len(e.Open)+len(e.Shut)+len(e.Internal) > MaxPrefixes || len(e.Dns) > MaxRoutes || len(e.Direct) > maxDirect || len(e.Probes) > maxProbes {
			return fmt.Errorf("environment %d: too many destinations", e.Index)
		}
		for _, s := range append(append([]string(nil), e.Open...), e.Shut...) {
			if prefix, err := netip.ParsePrefix(s); err != nil || !prefix.Addr().Is4() || prefix.Masked() != prefix {
				return fmt.Errorf("environment %d: destination %q", e.Index, s)
			}
		}
		// What goes directly by the network at the office is a destination;
		// its pages of presence are private (ARCHITECTURE.md 9.2).
		for _, s := range e.Internal {
			if prefix, err := netip.ParsePrefix(s); err != nil || !Internal(prefix) {
				return fmt.Errorf("environment %d: internal destination %q", e.Index, s)
			}
		}
		if len(e.Nts) > 4 || len(e.Nts) > 0 && e.Index != HostIndex {
			return errors.New("invalid time server list")
		}
		for i, s := range e.Nts {
			if a, err := netip.ParseAddr(s); err != nil || !a.Is4() || !a.IsGlobalUnicast() || slices.Contains(e.Nts[:i], s) {
				return errors.New("invalid time server")
			}
		}
		for _, s := range e.Probes {
			if a, err := netip.ParseAddrPort(s); err != nil || a.Port() == 0 || !Private(netip.PrefixFrom(a.Addr(), 32)) {
				return fmt.Errorf("environment %d: probe %q", e.Index, s)
			}
		}
		for _, r := range e.Dns {
			if r.Domain != "." && (!gate.ValidDomain(r.Domain) || len(r.Domain) > 253) {
				return fmt.Errorf("environment %d: domain %q", e.Index, r.Domain)
			}
			// A direct route takes the names of a domain outside the tunnels:
			// never all the names.
			if r.Direct {
				if r.Domain == "." || r.Server != "" || r.Shut || r.Internal || r.Source != "" {
					return fmt.Errorf("environment %d: direct route %q", e.Index, r.Domain)
				}
				continue
			}
			// Names refused without a server to ask.
			if r.Shut && r.Server == "" && r.Source == "" && !r.Internal {
				continue
			}
			if a, err := netip.ParseAddr(r.Server); err != nil || !a.Is4() || r.Internal && !Internal(netip.PrefixFrom(a, 32)) {
				return fmt.Errorf("environment %d: DNS %q", e.Index, r.Server)
			}
			// Through a tunnel, from the address of that tunnel (vpnvm.DNSSources);
			// directly, from none.
			if source, err := netip.ParseAddr(r.Source); r.Internal && r.Source != "" || !r.Internal && (err != nil || !vpnvm.DNSSources.Contains(source) || source.String() != r.Source) {
				return fmt.Errorf("environment %d: DNS source %q", e.Index, r.Source)
			}
		}
		for _, d := range e.Direct {
			if a, err := netip.ParseAddrPort(d); err != nil || !a.Addr().Is4() || a.Port() == 0 {
				return fmt.Errorf("environment %d: direct destination %q", e.Index, d)
			}
		}
	}
	// The address of a tunnel of IKEv2 reaches one server only, its own.
	reached := map[string]netip.Addr{}
	for _, s := range p.TunnelServers {
		server, err := netip.ParseAddrPort(s.Endpoint)
		if err != nil || !server.Addr().Is4() || server.Port() == 0 {
			return fmt.Errorf("server %q", s.Endpoint)
		}
		if s.Source == vpnvm.EncryptedVM {
			continue
		}
		if _, ok := vpnvm.EncryptedSlot(s.Source); !ok {
			return fmt.Errorf("server %q from %q", s.Endpoint, s.Source)
		}
		if other, ok := reached[s.Source]; ok && other != server.Addr() {
			return fmt.Errorf("two servers from %q", s.Source)
		}
		reached[s.Source] = server.Addr()
	}
	for _, r := range p.Resolvers {
		if a, err := netip.ParseAddr(r); err != nil || !a.Is4() {
			return fmt.Errorf("resolver %q", r)
		}
	}
	return nil
}

// PresenceTime is how long a proof of presence counts in the VM, from the
// start of its check: proved again every minute, it leaves room for a slow
// check and refresh; without osixia-atoll-agent, what rests on it ends with it
// (ARCHITECTURE.md 9.2).
const PresenceTime = 90 * time.Second

// directDNS tells whether d, a direct destination, is a DNS: that of a
// connection the computer is proved on the network of, the time servers
// being the only others (vpn.Linux.Plan).
func directDNS(d string) bool {
	a, err := netip.ParseAddrPort(d)
	return err == nil && a.Port() == 53
}

// onSite tells whether something of p rests on a presence.
func onSite(p *fwvmv1.Plan) bool {
	return slices.ContainsFunc(p.Environments, func(e *fwvmv1.Environment) bool {
		return len(e.Internal) != 0 || slices.ContainsFunc(e.Direct, directDNS) ||
			slices.ContainsFunc(e.Dns, func(r *fwvmv1.DnsRoute) bool { return r.Internal })
	})
}

// Withdrawn is p once its presence no longer counts: what rested on it is
// refused, never sent elsewhere, an environment kept within its tunnels
// closes, and the rest stays.
func Withdrawn(p *fwvmv1.Plan) *fwvmv1.Plan {
	p = proto.Clone(p).(*fwvmv1.Plan)
	for _, e := range p.Environments {
		e.Closed = e.Closed || e.Required && len(e.Internal) != 0
		e.Shut, e.Internal = append(e.Shut, e.Internal...), nil
		e.Direct = slices.DeleteFunc(e.Direct, directDNS)
		for _, r := range e.Dns {
			r.Shut = r.Shut || r.Internal
		}
	}
	return p
}

// privateNetworks are where a local network may be: the private networks,
// and the range operators share between their subscribers, which phones and
// organisations give too.
var privateNetworks = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10")}

// within tells whether prefix is IPv4 and within one of networks.
func within(prefix netip.Prefix, networks []netip.Prefix) bool {
	for _, n := range networks {
		if prefix.Addr().Is4() && n.Bits() <= prefix.Bits() && n.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

// Private tells whether prefix is IPv4 and within the private networks, or
// the range operators share between their subscribers (100.64.0.0/10),
// which organisations use too: where a page proving the presence at the
// office may be, never on the Internet (ARCHITECTURE.md 9.2).
func Private(prefix netip.Prefix) bool {
	return within(prefix, privateNetworks)
}

// Internal tells whether prefix may be reached directly at the office: any
// IPv4 destination an organisation declares, its own network or, for a
// connection that carries everything, all, but neither the addresses of a
// link alone (169.254.0.0/16) nor multicast, which are not destinations
// (ARCHITECTURE.md 9.2).
func Internal(prefix netip.Prefix) bool {
	if !prefix.Addr().Is4() || prefix.Masked() != prefix {
		return false
	}
	return !within(prefix, []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/4")})
}

// LocalNetwork is the network of address, a prefix the network itself gives
// or the person typed, when an environment may reach its devices, and the
// captive portal VM any port of it: private and of 65536 addresses at most,
// or a network could open all of Internet, or a whole private range, by what
// it announces (ARCHITECTURE.md 11.6.3). Empty otherwise.
func LocalNetwork(address string) string {
	p, err := netip.ParsePrefix(address)
	if err != nil || !p.Addr().Is4() || p.Bits() < 16 {
		return ""
	}
	for _, private := range privateNetworks {
		if private.Contains(p.Addr()) {
			return p.Masked().String()
		}
	}
	return ""
}

// Widens tells whether plan next only adds to former: every environment
// reaches at least what it reached, nothing it could no longer reach. In
// doubt, it does not: then the host cuts the paths of the VM while it
// applies next (Manager.Apply). Its names are compared whole, a route of a
// domain that only opens apart: a route added sends names elsewhere than
// before, which may be what is taken away.
func Widens(former, next *fwvmv1.Plan) bool {
	if next.Closed {
		return false
	}
	if former.Closed {
		// Everything was refused: any plan only adds.
		return true
	}
	if !slices.Equal(former.Resolvers, next.Resolvers) || !allIn(servers(former), servers(next)) {
		return false
	}
	for _, f := range former.Environments {
		i := slices.IndexFunc(next.Environments, func(e *fwvmv1.Environment) bool { return e.Index == f.Index })
		if i < 0 || !widensEnvironment(f, next.Environments[i]) {
			return false
		}
	}
	return true
}

func widensEnvironment(f, n *fwvmv1.Environment) bool {
	if !allIn(f.Nts, n.Nts) {
		return false
	}
	if f.Closed {
		// Nothing passed but its exceptions, which stay.
		return allIn(f.Direct, n.Direct) && allIn(f.Probes, n.Probes) && sameRoutes(f.Dns, n.Dns, true)
	}
	if n.Closed || n.Required && !f.Required || f.Local && !n.Local || f.Web != n.Web || f.Network != n.Network {
		return false
	}
	// Open destinations stay open; shut ones may open; internal ones stay.
	if !allIn(f.Open, n.Open) || !allIn(f.Internal, n.Internal) || !allIn(f.Direct, n.Direct) || !allIn(f.Probes, n.Probes) {
		return false
	}
	for _, s := range n.Shut {
		if !slices.Contains(f.Shut, s) {
			return false
		}
	}
	return sameRoutes(f.Dns, n.Dns, false)
}

// sameRoutes tells whether the names of routes go where they went, a route
// shut that opens apart; closed, the environment answered its direct routes
// only, and any other may change.
func sameRoutes(former, next []*fwvmv1.DnsRoute, closed bool) bool {
	if closed {
		keep := func(routes []*fwvmv1.DnsRoute) []*fwvmv1.DnsRoute {
			return slices.DeleteFunc(slices.Clone(routes), func(r *fwvmv1.DnsRoute) bool { return !r.Direct })
		}
		former, next = keep(former), keep(next)
	}
	return slices.EqualFunc(former, next, func(f, n *fwvmv1.DnsRoute) bool {
		return f.Domain == n.Domain && f.Server == n.Server && f.Direct == n.Direct && f.Internal == n.Internal && f.Source == n.Source && (f.Shut || !n.Shut)
	})
}

// servers are the servers of p, each with the address it is reached from.
func servers(p *fwvmv1.Plan) []string {
	out := make([]string, 0, len(p.TunnelServers))
	for _, s := range p.TunnelServers {
		out = append(out, s.Source+" "+s.Endpoint)
	}
	return out
}

// allIn tells whether every value of former is in next.
func allIn(former, next []string) bool {
	for _, v := range former {
		if !slices.Contains(next, v) {
			return false
		}
	}
	return true
}
