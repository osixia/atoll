package vpn

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// A plan the firewall VM fails to apply leaves every environment closed,
// and a refresh does not open it again before an Apply that succeeds.
func TestPartialApplyCannotReopenGateBeforeRetry(t *testing.T) {
	ctx := context.Background()
	v := testVPN()
	v.Id, v.Enabled = "010203040506", true
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	var gates []string
	fw := &fakeFirewall{fail: true}
	l := &Linux{Environments: []string{"debian"}, VM: &fakeVM{handshakes: map[string]int64{}}, Firewall: fw,
		Resolve: testResolve, Run: func(_ context.Context, path, input string, args ...string) (string, error) {
			if strings.HasSuffix(path, "/nft") {
				gates = append(gates, input)
			}
			return "", nil
		}}
	if err := l.Apply(ctx, []*agentv1.Vpn{v}); err == nil {
		t.Fatal("partial failure accepted")
	}
	if v.Link != "failed" || !l.needsApply || len(gates) < 2 || gates[len(gates)-1] != l.Rules(nil) || !fw.plans[len(fw.plans)-1].Closed {
		t.Fatal("partial application did not close the gate and report failure")
	}
	n := len(fw.plans)
	if err := l.Refresh(ctx, []*agentv1.Vpn{v}); !errors.Is(err, errNeedsApply) || len(fw.plans) != n {
		t.Fatal("refresh reopened a partially configured network")
	}
	fw.fail = false
	if err := l.Apply(ctx, []*agentv1.Vpn{v}); err != nil || l.needsApply || v.Link != "connecting" {
		t.Fatal("retry did not rebuild the network: ", err)
	}
}

func TestBlockFallsBackToDisablingTaps(t *testing.T) {
	var disabled []string
	l := &Linux{Environments: []string{"debian", "ubuntu"}, Firewall: &fakeFirewall{}, Run: func(_ context.Context, path, _ string, args ...string) (string, error) {
		if strings.HasSuffix(path, "/nft") {
			return "", errors.New("nft unavailable")
		}
		disabled = append(disabled, strings.Join(args, " "))
		return "", nil
	}}
	if l.Block(context.Background()) == nil || len(disabled) != 2 || disabled[0] != "link set dev at-env0 down" || disabled[1] != "link set dev at-env1 down" {
		t.Fatal("firewall failure did not disable all taps")
	}
}

// An idle tunnel, which no running environment uses, is taken down at once
// and its destinations shut, although its uses stay active.
func TestIdleTunnelDownAndShut(t *testing.T) {
	ctx := context.Background()
	v := testVPN()
	v.Id, v.Enabled, v.Link = "010203040506", true, "on"
	v.Uses = []*agentv1.Use{{Environment: "debian", On: true}}
	v.Idle = true
	vm := &fakeVM{handshakes: map[string]int64{}}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: &fakeFirewall{}, Resolve: testResolve,
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil }}
	if err := l.Apply(ctx, []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	if len(vm.config.GetTunnels()) != 0 || v.Link != "off" {
		t.Fatalf("idle tunnel kept: %v, link %q", vm.config.GetTunnels(), v.Link)
	}
	if e := l.Plan([]*agentv1.Vpn{v}).Environments[0]; len(e.Open) != 0 || !slices.Contains(e.Shut, "10.9.0.0/24") {
		t.Fatalf("destinations of an idle tunnel not shut: %v", e)
	}
}

// The firewall VM asleep, out of the Osixia Atoll session of an added
// session: as without its image, nothing reaches it, and the VPN VM is
// given no tunnel; awake again, the tunnel is prepared.
func TestAsleepFirewallKeepsEnvironmentsClosed(t *testing.T) {
	ctx := context.Background()
	v := testVPN()
	v.Id, v.Enabled = "010203040506", true
	v.Uses = []*agentv1.Use{{Environment: "debian", On: true}}
	vm := &fakeVM{config: &vpnvmv1.Config{Tunnels: []*vpnvmv1.Tunnel{{Id: v.Id}}}}
	fw := &fakeFirewall{}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: fw, Resolve: testResolve, Asleep: true,
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil }}
	if err := l.Apply(ctx, []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	if v.Link != "failed" || v.Failure != asleepFailure || len(fw.plans) != 0 || len(vm.config.GetTunnels()) != 0 {
		t.Fatalf("link %q %q, plans %v, tunnels %v", v.Link, v.Failure, fw.plans, vm.config.GetTunnels())
	}
	if err := l.Refresh(ctx, []*agentv1.Vpn{v}); err != nil || v.Link != "failed" || len(fw.plans) != 0 {
		t.Fatalf("refresh: %q %v %v", v.Link, err, fw.plans)
	}
	l.Asleep = false
	if err := l.Apply(ctx, []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	if len(fw.plans) == 0 || len(vm.config.GetTunnels()) != 1 {
		t.Fatalf("awake: plans %v, tunnels %v", fw.plans, vm.config.GetTunnels())
	}
}

// testResolve finds every server at 198.51.100.7.
func testResolve(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
}

// Without the image of the VPN VM or of the firewall VM, the environments
// have their links, without network, and every tunnel wanted says why it
// is down: nothing mounted on the host.
func TestMissingVMsKeepEnvironmentsClosed(t *testing.T) {
	ctx := context.Background()
	v := testVPN()
	v.Id, v.Enabled = "010203040506", true
	v.Uses = []*agentv1.Use{{Environment: "debian", On: true}}
	var commands []string
	l := &Linux{Environments: []string{"debian"}, Firewall: &fakeFirewall{}, Run: func(_ context.Context, path, input string, args ...string) (string, error) {
		commands = append(commands, path+" "+strings.Join(args, " ")+" "+input)
		return "", nil
	}}
	if err := l.Apply(ctx, []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	if v.Link != "failed" || v.Failure != missingFailure {
		t.Fatalf("link %q %q", v.Link, v.Failure)
	}
	if !slices.Contains(commands, "/usr/sbin/ip link set dev at-env0 up ") {
		t.Fatalf("no link for debian: %v", commands)
	}
	for _, c := range commands {
		if strings.Contains(c, "wireguard") || strings.Contains(c, "/usr/bin/wg") || strings.Contains(c, "address") || strings.Contains(c, "tc ") {
			t.Fatalf("something mounted on the host: %s", c)
		}
	}
	if err := l.Refresh(ctx, []*agentv1.Vpn{v}); err != nil || v.Link != "failed" {
		t.Fatalf("refresh: %q %v", v.Link, err)
	}
	if !strings.Contains(l.Rules([]*agentv1.Vpn{v}), `forward iifname "at-env*" drop`) {
		t.Fatal("the links of the environments not dropped by the host")
	}
}
