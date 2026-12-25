package vpn

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/fwvm"
	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The computer requires its tunnel, down: closed, it still asks the name of
// the server and the time outside the tunnel, and its tunnel takes its
// address as a source once up.
func TestHostBehindTheFirewall(t *testing.T) {
	timesyncdConf = filepath.Join(t.TempDir(), "timesyncd.conf")
	vm, fw := &fakeVM{handshakes: map[string]int64{}}, &fakeFirewall{}
	var commands []string
	l := &Linux{Environments: []string{"debian", "ubuntu"}, VM: vm, Firewall: fw, NetworkVM: true,
		Upstream: func() ([]string, []string) { return []string{"192.168.1.1"}, nil },
		Run: func(_ context.Context, path, _ string, args ...string) (string, error) {
			commands = append(commands, filepath.Base(path)+" "+strings.Join(args, " "))
			if filepath.Base(path) == "timedatectl" {
				return "ntp.ubuntu.com 192.0.2.9\n", nil
			}
			return "", nil
		},
		Resolve: func(_ context.Context, name string) ([]netip.Addr, error) {
			if name == "ntp.ubuntu.com" {
				return []netip.Addr{netip.MustParseAddr("185.125.190.56")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	v := testVPN()
	v.Id = "010203040506"
	v.Uses = []*agentv1.Use{{Environment: HostEnvironment, Required: true}}
	l.SetTunnelsOnly([]string{HostEnvironment})
	if err := l.Apply(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	plan := fw.plans[len(fw.plans)-1]
	host := plan.Environments[2]
	if len(plan.Environments) != 3 || host.Index != fwvm.HostIndex || !host.Required || !host.Closed || host.Local {
		t.Fatalf("computer in the plan: %v", host)
	}
	if !slices.Equal(plan.Resolvers, []string{"192.168.1.1"}) {
		t.Errorf("resolvers %v", plan.Resolvers)
	}
	direct := func(e *fwvmv1.Environment) (names []string) {
		for _, r := range e.Dns {
			if r.Direct {
				names = append(names, r.Domain)
			}
		}
		return names
	}
	if !slices.Equal(direct(host), []string{"ntp.ubuntu.com", "vpn.example.org"}) || !slices.Equal(host.Direct, []string{"185.125.190.56:123"}) {
		t.Errorf("exceptions: %v %v", direct(host), host.Direct)
	}
	if len(direct(plan.Environments[1])) > 0 {
		t.Error("an environment asks names outside its tunnels")
	}
	if b, err := os.ReadFile(timesyncdConf); err != nil || !strings.Contains(string(b), "NTP=185.125.190.56\n") || !slices.Contains(commands, "systemctl try-restart systemd-timesyncd.service") {
		t.Errorf("systemd-timesyncd: %q %v %q", b, err, commands)
	}
	if !slices.Equal(vm.config.Tunnels[0].Sources, []string{"10.203.62.2"}) {
		t.Errorf("sources of the tunnel %v", vm.config.Tunnels[0].Sources)
	}
	rules := l.Rules([]*agentv1.Vpn{v})
	if !strings.Contains(rules, `input iifname "at-fwh" ct state established,related accept`) || strings.Contains(rules, `"at-nvh" ct state`) {
		t.Errorf("rules of the host:\n%s", rules)
	}
	// The network gives its own time servers: those alone.
	l.Upstream = func() ([]string, []string) { return []string{"192.168.1.1"}, []string{"192.168.1.1"} }
	vm.handshakes[v.Id] = time.Now().Unix()
	if err := l.Refresh(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	host = fw.plans[len(fw.plans)-1].Environments[2]
	if host.Closed || !slices.Equal(host.Direct, []string{"192.168.1.1:123"}) || !slices.Equal(direct(host), []string{"vpn.example.org"}) {
		t.Errorf("with the time of the network: %v", host)
	}
	if err := fwvm.Validate(fw.plans[len(fw.plans)-1]); err != nil {
		t.Error(err)
	}
}

// An environment kept from Wi-Fi has no network while the computer is on
// Wi-Fi, and has it again on cable.
func TestMedia(t *testing.T) {
	medium := "wifi"
	fw := &fakeFirewall{}
	l := &Linux{Environments: []string{"debian", "ubuntu"}, VM: &fakeVM{handshakes: map[string]int64{}}, Firewall: fw, NetworkVM: true,
		Medium: func() string { return medium },
		Run:    func(context.Context, string, string, ...string) (string, error) { return "", nil }}
	l.SetMedia(nil, []string{"debian"})
	if p := l.Plan([]*agentv1.Vpn{}); !p.Environments[0].Closed || p.Environments[1].Closed {
		t.Fatalf("on Wi-Fi: %v", p.Environments)
	}
	medium = "wired"
	if p := l.Plan([]*agentv1.Vpn{}); p.Environments[0].Closed {
		t.Fatalf("on cable: %v", p.Environments)
	}
	for _, unknown := range []string{"", "unknown"} {
		medium = unknown
		if p := l.Plan([]*agentv1.Vpn{}); !p.Environments[0].Closed || p.Environments[1].Closed {
			t.Fatalf("medium %q: %v", unknown, p.Environments)
		}
		l.SetMedia([]string{"ubuntu"}, []string{"debian"})
		if p := l.Plan([]*agentv1.Vpn{}); !p.Environments[0].Closed || !p.Environments[1].Closed {
			t.Fatalf("medium %q with both restrictions: %v", unknown, p.Environments)
		}
		l.SetMedia(nil, []string{"debian"})
	}
}

func TestMediaChoice(t *testing.T) {
	s := testService(t, AllRights)
	set := func(enabled bool) string {
		return s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_WIFI, Environment: "debian", Enabled: enabled}).Error
	}
	if set(false) == "" {
		t.Fatal("kept from Wi-Fi without the network VM")
	}
	s.MediaChoice = true
	if err := set(false); err != "" {
		t.Fatal(err)
	}
	r := s.Snapshot()
	if !r.MediaChoice || !slices.Equal(r.NoWifi, []string{"debian"}) || len(r.NoWired) != 0 {
		t.Fatalf("%v %v %v", r.MediaChoice, r.NoWifi, r.NoWired)
	}
	if err := set(true); err != "" || len(s.Snapshot().NoWifi) != 0 {
		t.Fatal("Wi-Fi not given back", err)
	}
	if s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_WIRED, Environment: HostEnvironment}).Error == "" {
		t.Error("the computer kept from the cable")
	}
	s.Wake()
	s.Wake() // never blocks
}

// Without the network VM, the way the computer is connected is unknown: an
// environment kept from one way is closed, and the way may be given back.
func TestMediaUnknown(t *testing.T) {
	l := &Linux{Environments: []string{"debian", "ubuntu"}, VM: &fakeVM{handshakes: map[string]int64{}}, Firewall: &fakeFirewall{},
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil }}
	l.SetMedia(nil, []string{"debian"})
	if p := l.Plan([]*agentv1.Vpn{}); !p.Environments[0].Closed || p.Environments[1].Closed {
		t.Fatalf("medium unknown: %v", p.Environments)
	}
	s := testService(t, AllRights)
	s.state.NoWifi = []string{"debian"}
	if err := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_WIFI, Environment: "debian", Enabled: true}).Error; err != "" || len(s.Snapshot().NoWifi) != 0 {
		t.Fatalf("Wi-Fi not given back without the network VM: %s", err)
	}
}

// The captive portal VM comes last, kept to the web, the local network
// included, never closed by the tunnels of the computer.
func TestPortalBehindTheFirewall(t *testing.T) {
	l := &Linux{Environments: []string{"debian", "ubuntu"}, VM: &fakeVM{handshakes: map[string]int64{}}, Firewall: &fakeFirewall{}, NetworkVM: true, Portal: true,
		Upstream:      func() ([]string, []string) { return nil, nil },
		UplinkAddress: func() string { return "172.16.51.101/24" },
		Run:           func(context.Context, string, string, ...string) (string, error) { return "", nil }}
	v := testVPN()
	v.Id = "010203040506"
	v.Uses = []*agentv1.Use{{Environment: HostEnvironment, Required: true}}
	p := l.Plan([]*agentv1.Vpn{v})
	portal := p.Environments[len(p.Environments)-1]
	if len(p.Environments) != 4 || portal.Index != fwvm.PortalIndex || !portal.Web || !portal.Local || portal.Closed || portal.Required || portal.Network != "172.16.51.0/24" {
		t.Fatalf("portal: %v", portal)
	}
	if !strings.Contains(l.Rules([]*agentv1.Vpn{v}), `input iifname "at-portal" drop`) {
		t.Error("the host takes from the tap of the portal VM")
	}
}

// The policy keeps the page of a captive portal from opening: the portal VM
// reaches nothing and the interface is given no tap for it.
func TestPortalRefused(t *testing.T) {
	l := &Linux{Environments: []string{"debian"}, VM: &fakeVM{handshakes: map[string]int64{}}, Firewall: &fakeFirewall{}, NetworkVM: true, Portal: true,
		Upstream:      func() ([]string, []string) { return nil, nil },
		UplinkAddress: func() string { return "172.16.51.101/24" },
		Run:           func(context.Context, string, string, ...string) (string, error) { return "", nil }}
	l.SetCut([]string{PortalEnvironment})
	p := l.Plan([]*agentv1.Vpn{})
	portal := p.Environments[len(p.Environments)-1]
	if portal.Index != fwvm.PortalIndex || !portal.Closed || portal.Web || portal.Local {
		t.Fatalf("portal: %v", portal)
	}
	if err := fwvm.Validate(p); err != nil {
		t.Fatal(err)
	}
	s := testService(t, AllRights)
	s.PortalTap = fwvm.PortalTap
	if r := s.Snapshot(); r.PortalRefused || r.EnvironmentTaps[PortalEnvironment] != fwvm.PortalTap || slices.Contains(s.cut(), PortalEnvironment) {
		t.Fatalf("allowed: %v", r.EnvironmentTaps)
	}
	s.PortalRefused = func() bool { return true }
	if r := s.Snapshot(); !r.PortalRefused || r.EnvironmentTaps[PortalEnvironment] != "" || !slices.Contains(s.cut(), PortalEnvironment) || slices.Contains(r.NoNetwork, PortalEnvironment) {
		t.Fatalf("refused: %v %v", r.EnvironmentTaps, r.NoNetwork)
	}
}

// The islets that may reach the local network reach that of the computer
// alone, whoever holds its cards, followed at each change; none otherwise.
func TestLocalNetworkOfTheComputer(t *testing.T) {
	address := "192.168.1.20/24"
	l := &Linux{Environments: []string{"debian", "ubuntu"}, VM: &fakeVM{handshakes: map[string]int64{}}, Firewall: &fakeFirewall{},
		Upstream: func() ([]string, []string) { return nil, nil }}
	l.SetLocal([]string{"debian"})
	check := func(want string) {
		t.Helper()
		p := l.Plan([]*agentv1.Vpn{})
		if e := p.Environments; !e[0].Local || e[0].Network != want || e[1].Local || e[1].Network != "" || l.LocalNetwork() != want {
			t.Fatalf("on %q: %v", address, e)
		}
		if err := fwvm.Validate(p); err != nil {
			t.Fatal(err)
		}
	}
	check("") // nothing tells it
	l.UplinkAddress = func() string { return address }
	for _, network := range []struct{ address, want string }{
		{"192.168.1.20/24", "192.168.1.0/24"}, {"10.20.30.40/16", "10.20.0.0/16"}, {"100.64.3.4/22", "100.64.0.0/22"},
		{"10.20.30.40/8", ""}, {"203.0.113.9/24", ""}, {"", ""},
	} {
		address = network.address
		check(network.want)
	}
}
