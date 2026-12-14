package vpn

import (
	"context"
	"net/netip"
	"testing"
	"time"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Two organisations with the same DNS, each for its islet: the names of
// each are asked from the address of its own tunnel, kept when the other
// connection goes, and refused while its tunnel is down, never asked
// through the other (ARCHITECTURE.md 11.6.3).
func TestSameDNSTwoOrganisations(t *testing.T) {
	vm, fw := &fakeVM{handshakes: map[string]int64{}}, &fakeFirewall{}
	l := &Linux{Environments: []string{"debian", "ubuntu"}, VM: vm, Firewall: fw,
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	a, b := testVPN(), testVPN()
	a.Id, b.Id = "0a0000000000", "0b0000000000"
	a.Dns, b.Dns = []string{"10.9.0.53"}, []string{"10.9.0.53"}
	b.PeerKey = testKey(3)
	a.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	b.Uses = []*agentv1.Use{{Environment: "ubuntu", Required: true}}
	ctx := context.Background()
	if err := l.Apply(ctx, []*agentv1.Vpn{a, b}); err != nil {
		t.Fatal(err)
	}
	if err := vpnvm.Validate(vm.config); err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{}
	for _, tunnel := range vm.config.Tunnels {
		sources[tunnel.Id] = tunnel.DnsSource
	}
	if sources[a.Id] == "" || sources[a.Id] == sources[b.Id] {
		t.Fatalf("sources of the tunnels %v", sources)
	}
	routes := func(index int) []*fwvmv1.DnsRoute { return fw.plans[len(fw.plans)-1].Environments[index].Dns }
	for index, id := range []string{a.Id, b.Id} {
		for _, r := range routes(index) {
			if r.Server == "10.9.0.53" && r.Source != sources[id] {
				t.Fatalf("islet %d asks %s from %q, its tunnel from %q", index, r.Domain, r.Source, sources[id])
			}
		}
	}
	// The other connection goes: the address of b stays, the slot of a is
	// not taken by b.
	if err := l.Apply(ctx, []*agentv1.Vpn{b}); err != nil {
		t.Fatal(err)
	}
	if got := vm.config.Tunnels[0].DnsSource; got != sources[b.Id] {
		t.Fatalf("source of b moved from %s to %s", sources[b.Id], got)
	}
	// b down: its names refused, still from its own address.
	vm.handshakes[b.Id] = 0
	l.since[b.Id] = time.Now().Add(-time.Minute)
	if err := l.Refresh(ctx, []*agentv1.Vpn{b}); err != nil {
		t.Fatal(err)
	}
	for _, r := range routes(1) {
		if r.Server == "10.9.0.53" && (!r.Shut || r.Source != sources[b.Id]) {
			t.Fatalf("names of b with its tunnel down: %v", r)
		}
	}
}

// Apply closes every environment, confirmed, only when a DNS source is freed
// and at its first time: not at each try of a tunnel down, which would cut
// them all each time.
func TestApplyClosesOnlyToFreeASource(t *testing.T) {
	vm, fw := &fakeVM{handshakes: map[string]int64{}}, &fakeFirewall{}
	l := &Linux{Environments: []string{"debian", "ubuntu"}, VM: vm, Firewall: fw,
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	a, b := testVPN(), testVPN()
	a.Id, b.Id = "0a0000000000", "0b0000000000"
	b.PeerKey = testKey(3)
	a.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	b.Uses = []*agentv1.Use{{Environment: "ubuntu", Required: true}}
	closings := func() int {
		n := 0
		for _, p := range fw.plans {
			if p.Closed {
				n++
			}
		}
		return n
	}
	ctx := context.Background()
	if err := l.Apply(ctx, []*agentv1.Vpn{a, b}); err != nil {
		t.Fatal(err)
	}
	if closings() != 1 {
		t.Fatalf("%d closings at the first Apply", closings())
	}
	// Again, as a tunnel down tries again: no closing.
	if err := l.Apply(ctx, []*agentv1.Vpn{a, b}); err != nil {
		t.Fatal(err)
	}
	if closings() != 1 {
		t.Fatalf("%d closings at a try again", closings())
	}
	// a goes: closed before anything else, its source freed.
	before := len(fw.plans)
	if err := l.Apply(ctx, []*agentv1.Vpn{b}); err != nil {
		t.Fatal(err)
	}
	if closings() != 2 || !fw.plans[before].Closed {
		t.Fatalf("closings %d, first plan after a went %v", closings(), fw.plans[before])
	}
}
