package main

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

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
	ra, rb := tunnelRules(a), tunnelRules(b)
	for _, r := range ra {
		if slices.ContainsFunc(rb, func(o []string) bool { return slices.Equal(o, r) }) {
			t.Fatalf("the same rule %v leads into both tunnels", r)
		}
	}
	if !slices.ContainsFunc(ra, func(r []string) bool {
		return slices.Equal(r, []string{"from", "10.203.254.16/32", "to", "10.9.0.53/32"})
	}) {
		t.Fatalf("rules of a: %v", ra)
	}
	// Without its address, no rule takes its DNS.
	a.DnsSource = ""
	for _, r := range tunnelRules(a) {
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
