package fwvm

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/gate"
	"github.com/osixia/atoll/agent/internal/vpnvm"
)

// Every index a link may take, the computer and the portal included, is a
// source the VPN VM accepts, and has its own MAC address.
func TestEveryIndexFits(t *testing.T) {
	macs := map[string]bool{}
	for i := range MaxEnvironments {
		if !vpnvm.Environments.Contains(netip.MustParseAddr(gate.Guest(i))) {
			t.Fatalf("index %d outside the sources of the VPN VM", i)
		}
		mac := EnvironmentMAC(i)
		if macs[mac] || mac == ClearMAC || mac == EncryptedMAC || mac == UplinkMAC {
			t.Fatalf("index %d: MAC %s taken", i, mac)
		}
		macs[mac] = true
	}
	if HostIndex >= MaxEnvironments || PortalIndex >= MaxEnvironments || HostIndex == PortalIndex {
		t.Fatal("reserved indices out of bounds")
	}
}

// The link of the computer loses any other address before it takes its
// own, such as one of a former numbering, and only then comes up.
func TestHostLinkFlushesFormerAddresses(t *testing.T) {
	m := &Manager{}
	var commands [][]string
	m.Command = func(_ context.Context, path string, args ...string) error {
		commands = append(commands, append([]string{path}, args...))
		return nil
	}
	if err := m.hostLink(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(commands) < 3 || strings.Join(commands[0], " ") != "/usr/sbin/ip -4 address flush dev "+HostTap ||
		strings.Join(commands[1], " ") != "/usr/sbin/ip address replace "+gate.Guest(HostIndex)+"/30 dev "+HostTap ||
		strings.Join(commands[2], " ") != "/usr/sbin/ip link set dev "+HostTap+" up" {
		t.Fatalf("commands %v", commands)
	}
}

// Without the network VM, the computer leaves its link: down, without
// address nor resolver.
func TestLinksWithoutTheNetworkVM(t *testing.T) {
	var commands []string
	links := map[string]bool{}
	m := &Manager{SetLink: func(_ context.Context, name string, up bool) error { links[name] = up; return nil }}
	m.Command = func(_ context.Context, path string, args ...string) error {
		commands = append(commands, strings.Join(append([]string{path}, args...), " "))
		return nil
	}
	m.Sysctl = func(string, string) error { return nil }
	if err := m.Links(context.Background()); err != nil {
		t.Fatal(err)
	}
	if links[HostTap] {
		t.Error("the link of the computer up without the network VM")
	}
	for _, want := range []string{"/usr/sbin/ip -4 address flush dev " + HostTap, "/usr/bin/resolvectl revert " + HostTap} {
		if !slices.Contains(commands, want) {
			t.Errorf("no %q in %v", want, commands)
		}
	}
	for _, c := range commands {
		if strings.Contains(c, "route replace default") {
			t.Errorf("%q without the network VM", c)
		}
	}
	// With it, the computer goes out by the link.
	m.Config.UplinkTo = "at-nvf"
	commands = nil
	if err := m.Links(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(commands, "/usr/sbin/ip link set dev "+HostTap+" up") || !slices.ContainsFunc(commands, func(c string) bool { return strings.Contains(c, "route replace default via") }) {
		t.Errorf("the computer not behind the VM: %v", commands)
	}
}
