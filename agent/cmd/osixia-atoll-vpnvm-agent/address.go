package main

import (
	"errors"
	"log"
	"net/netip"
	"strconv"

	"github.com/osixia/atoll/agent/internal/conntrack"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

// The address of a tunnel of IKEv2 is chosen by its server, which is not
// trusted for it (ARCHITECTURE.md 11.6.3). The destinations of the tunnel
// are open only while the address in use is on its interface, checked: they
// are unreachable before, and while one replaces another. They stay in the
// table of the tunnel all along, so that nothing falls through to another.

// errGiven refuses the address a server gave.
var errGiven = errors.New("not an address its server may give")

// specialAddresses are never those of a computer.
var specialAddresses = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
}

// acceptable tells whether the server of tunnel may give it address: not one
// of the links of Atoll, a special one, nor one the VM reaches or has for
// another purpose: this address, taken by the VM, would no longer be reached
// by any tunnel.
func (t *tunnels) acceptable(tunnel *vpnvmv1.Tunnel, address string) bool {
	a, err := netip.ParseAddr(address)
	if err != nil || !a.Is4() || vpnvm.Links.Contains(a) {
		return false
	}
	for _, p := range specialAddresses {
		if p.Contains(a) {
			return false
		}
	}
	for _, other := range t.config.Tunnels {
		if e, err := netip.ParseAddrPort(other.Endpoint); err != nil || e.Addr() == a {
			return false
		}
		for _, dns := range other.Dns {
			if d, err := netip.ParseAddr(dns); err != nil || d == a {
				return false
			}
		}
		if other.Id == tunnel.Id {
			continue
		}
		if t.given[other.Id] == address {
			return false
		}
		for _, own := range other.Addresses {
			if p, err := netip.ParsePrefix(own); err != nil || p.Addr() == a {
				return false
			}
		}
	}
	return true
}

// addressIKE has the tunnel at index i of the configuration stand on
// address, given by its server. One refused ends its connection, tried again
// later (retryAlgorithms).
func (t *tunnels) addressIKE(tunnel *vpnvmv1.Tunnel, i int, address string) error {
	if !t.acceptable(tunnel, address) {
		err := t.closeIKE(tunnel, i)
		if t.failure(tunnel.Id) != vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ADDRESS {
			t.setFailure(tunnel.Id, vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ADDRESS)
			end := func() {
				// Without answer, swanctl fails although the connection ends.
				_, _ = t.run(swanctlPath, "", terminate(ikeName(tunnel))...)
			}
			if t.command != nil {
				end()
			} else {
				go end()
			}
		}
		return errors.Join(errGiven, err)
	}
	// Put once, not at each status: its interface keeps it.
	if t.given[tunnel.Id] == address {
		return nil
	}
	if err := t.closeIKE(tunnel, i); err != nil {
		return err
	}
	if _, err := t.run(ip, "", "address", "add", address+"/32", "dev", vpnvm.Interface(tunnel.Id)); err != nil {
		return err
	}
	// The connections of its environments kept the former address, or one
	// of another interface before there was any: forgotten, they are masked
	// again by this one.
	if err := t.forgetTunnel(tunnel); err != nil {
		return err
	}
	if err := routeIKE(tunnel, tableOf(i), true, t.run); err != nil {
		return errors.Join(err, t.closeIKE(tunnel, i))
	}
	if t.given == nil {
		t.given = map[string]string{}
	}
	t.given[tunnel.Id] = address
	return nil
}

// closeIKE makes the destinations of the tunnel at index i of the
// configuration unreachable, then takes the address of its interface off.
func (t *tunnels) closeIKE(tunnel *vpnvmv1.Tunnel, i int) error {
	delete(t.given, tunnel.Id)
	if err := routeIKE(tunnel, tableOf(i), false, t.run); err != nil {
		return err
	}
	_, err := t.run(ip, "", "address", "flush", "dev", vpnvm.Interface(tunnel.Id))
	return err
}

// stillOpen tells whether tunnel keeps, in the configuration to come, its
// connection and the address on its interface.
func (t *tunnels) stillOpen(tunnel *vpnvmv1.Tunnel) bool {
	before, known := t.loaded[tunnel.Id]
	return t.given[tunnel.Id] != "" && known && before.same(loadedOf(tunnel)) && !t.charonStopped()
}

// routeIKE leads the destinations of tunnel to its interface when open, and
// makes them unreachable otherwise, each replaced at once.
func routeIKE(tunnel *vpnvmv1.Tunnel, table string, open bool, run func(string, string, ...string) (string, error)) error {
	for _, p := range tunnel.AllowedIps {
		args := []string{"route", "replace", "unreachable", p, "table", table}
		if open {
			args = []string{"route", "replace", p, "dev", vpnvm.Interface(tunnel.Id), "table", table}
		}
		if _, err := run(ip, "", args...); err != nil {
			return err
		}
	}
	return nil
}

// tableOf is the routing table of the tunnel at index i of the configuration.
func tableOf(i int) string { return strconv.Itoa(firstTable + i) }

// forgetTunnel forgets the connections tracked for the environments of
// tunnel, and for its DNS.
func (t *tunnels) forgetTunnel(tunnel *vpnvmv1.Tunnel) error {
	var addresses []netip.Addr
	for _, s := range append([]string{tunnel.DnsSource}, tunnel.Sources...) {
		if a, err := netip.ParseAddr(s); err == nil {
			addresses = append(addresses, a)
		}
	}
	if len(addresses) == 0 {
		return nil
	}
	forget := t.forget
	if forget == nil {
		forget = conntrack.Forget
	}
	if err := forget(addresses); err != nil {
		log.Printf("tunnel %s: connections not forgotten: %v", tunnel.Id, err)
		return err
	}
	return nil
}
