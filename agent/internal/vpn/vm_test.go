package vpn

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/fwvm"
	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// fakeVM stands for the VPN VM: it keeps the latest configuration and
// reports handshakes.
type fakeVM struct {
	config     *vpnvmv1.Config
	handshakes map[string]int64
	probes     map[string]vpnvmv1.Probe
	keys       map[string][]byte
	challenges map[string][]byte
	answers    map[string]vpnvm.Answer
	addresses  map[string]string
	failures   map[string]vpnvmv1.TunnelFailure
}

func (f *fakeVM) Configure(_ context.Context, c *vpnvmv1.Config) error {
	// As wg syncconf, another key ends the session of a tunnel.
	for _, t := range c.Tunnels {
		for _, old := range f.config.GetTunnels() {
			if old.Id == t.Id && string(old.PeerKey) != string(t.PeerKey) {
				delete(f.handshakes, t.Id)
			}
		}
	}
	f.config = c
	return vpnvm.Validate(c)
}
func (f *fakeVM) Handshake(id string) int64               { return f.handshakes[id] }
func (f *fakeVM) Failure(id string) vpnvmv1.TunnelFailure { return f.failures[id] }
func (f *fakeVM) Probe(id string) vpnvmv1.Probe           { return f.probes[id] }
func (f *fakeVM) ProbeKey(id string) []byte               { return f.keys[id] }
func (f *fakeVM) Challenge(_ context.Context, id string, c []byte) error {
	if f.challenges == nil {
		f.challenges = map[string][]byte{}
	}
	f.challenges[id] = c
	return nil
}
func (f *fakeVM) SignedAnswer(id string) vpnvm.Answer { return f.answers[id] }
func (f *fakeVM) ProbeAddress(id string) string       { return f.addresses[id] }

func TestTunnelsInTheVM(t *testing.T) {
	vm := &fakeVM{handshakes: map[string]int64{}}
	var commands []string
	l := &Linux{Environments: []string{"debian", "ubuntu"}, VM: vm, Firewall: &fakeFirewall{},
		Run: func(_ context.Context, path, _ string, args ...string) (string, error) {
			commands = append(commands, path[strings.LastIndex(path, "/")+1:]+" "+strings.Join(args, " "))
			return "", nil
		},
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("198.51.100.7")}, nil
		}}
	v := testVPN()
	v.Id = "010203040506"
	v.Addresses = append(v.Addresses, "fd00::2/128")
	v.Uses = []*agentv1.Use{{Environment: "ubuntu", Required: true}}
	l.SetTunnelsOnly([]string{"ubuntu"})
	if err := l.Apply(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	for _, c := range commands {
		if strings.HasPrefix(c, "wg ") || strings.Contains(c, "type wireguard") {
			t.Fatalf("a tunnel mounted on the host: %s", c)
		}
	}
	if len(vm.config.GetTunnels()) != 1 {
		t.Fatalf("configuration of the VM %v", vm.config)
	}
	tunnel := vm.config.Tunnels[0]
	if tunnel.Endpoint != "198.51.100.7:51820" || !slices.Equal(tunnel.Sources, []string{"10.203.1.2"}) ||
		!slices.Equal(tunnel.Addresses, []string{"10.9.0.2/32"}) || len(tunnel.PrivateKey) != 32 {
		t.Fatalf("tunnel %v", tunnel)
	}

	// The encrypted side reaches the server only, even before the handshake;
	// the required environment stays closed until it.
	p := l.Plan([]*agentv1.Vpn{v})
	if !slices.Equal(serversOf(p), []string{"10.203.255.2 198.51.100.7:51820"}) || !p.Environments[1].Closed || len(p.Environments[1].Open) != 0 {
		t.Fatalf("before the handshake: %v", p)
	}
	vm.handshakes[v.Id] = time.Now().Unix()
	if err := l.Refresh(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	if v.Link != "on" {
		t.Fatalf("link %s after the handshake", v.Link)
	}
	// ubuntu reaches its destinations by the tunnel; debian, which uses no
	// tunnel, none of them.
	p = l.Plan([]*agentv1.Vpn{v})
	if e := p.Environments[1]; e.Closed || !slices.Contains(e.Open, "10.9.0.0/24") {
		t.Fatalf("ubuntu after the handshake: %v", e)
	}
	if slices.Contains(p.Environments[0].Open, "10.9.0.0/24") {
		t.Fatal("debian may reach the tunnels of ubuntu")
	}
	// Closed, the plan lets the VM reach no server.
	if blocked := l.Plan(nil); !blocked.Closed || len(blocked.TunnelServers) != 0 {
		t.Fatal("the closed plan lets the VM reach its servers")
	}
}

// fakeFirewall stands for the firewall VM: it keeps the plans, and fails
// the plans that open anything while fail is set.
type fakeFirewall struct {
	plans []*fwvmv1.Plan
	fail  bool
	// cuts are the withdrawals, during, if set, what an Apply runs before
	// its end.
	cuts   atomic.Uint64
	during func(*fwvmv1.Plan) error
}

func (f *fakeFirewall) Withdraw(number uint64) error { f.cuts.Store(number); return nil }

func (f *fakeFirewall) Apply(_ context.Context, p *fwvmv1.Plan) error {
	f.plans = append(f.plans, p)
	if err := fwvm.Validate(p); err != nil {
		return err
	}
	if f.during != nil {
		if err := f.during(p); err != nil {
			return err
		}
	}
	if f.fail && !p.Closed {
		return errors.New("plan not applied")
	}
	return nil
}
func (f *fakeFirewall) Block(ctx context.Context) error {
	return f.Apply(ctx, &fwvmv1.Plan{Closed: true})
}

func TestFirewallInTheVM(t *testing.T) {
	vm, fw := &fakeVM{handshakes: map[string]int64{}}, &fakeFirewall{}
	var commands []string
	l := &Linux{Environments: []string{"debian", "ubuntu"}, VM: vm, Firewall: fw,
		Run: func(_ context.Context, path, _ string, args ...string) (string, error) {
			commands = append(commands, path[strings.LastIndex(path, "/")+1:]+" "+strings.Join(args, " "))
			return "", nil
		},
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	v := testVPN()
	v.Id = "010203040506"
	v.Uses = []*agentv1.Use{{Environment: "ubuntu", Required: true}}
	l.SetTunnelsOnly([]string{"ubuntu"})
	if err := l.Apply(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	for _, c := range commands {
		if strings.Contains(c, "address replace") || strings.Contains(c, "route ") || strings.Contains(c, "rule ") {
			t.Fatalf("the host routes the environments itself: %s", c)
		}
	}
	plan := fw.plans[len(fw.plans)-1]
	if len(plan.Environments) != 2 || !plan.Environments[1].Required || !plan.Environments[1].Closed || !slices.Equal(serversOf(plan), []string{"10.203.255.2 198.51.100.7:51820"}) {
		t.Fatalf("plan %v", plan)
	}
	rules := l.Rules([]*agentv1.Vpn{v})
	if !strings.Contains(rules, `forward iifname "at-fwu" ip saddr 10.203.253.2 accept`) || strings.Contains(rules, `"at-env1" accept`) {
		t.Fatalf("rules of the host:\n%s", rules)
	}
	// Up, the plan opens the tunnel of ubuntu.
	vm.handshakes[v.Id] = time.Now().Unix()
	if err := l.Refresh(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	if p := fw.plans[len(fw.plans)-1]; p.Environments[1].Closed || !slices.Equal(p.Environments[1].Open, []string{"10.9.0.0/24"}) {
		t.Fatalf("plan after the handshake %v", p)
	}
	// Closed, the firewall VM closes, and the host lets nothing through.
	if err := l.Block(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !fw.plans[len(fw.plans)-1].Closed || strings.Contains(l.Rules(nil), "10.203.253.2 accept") {
		t.Fatal("the closed gate lets the firewall VM through")
	}
}

func TestTunnelStaysUpWhenItsUseChanges(t *testing.T) {
	vm := &fakeVM{handshakes: map[string]int64{}}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: &fakeFirewall{}, Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	v := testVPN()
	v.Id = "010203040506"
	v.Uses = []*agentv1.Use{{Environment: "debian"}}
	if err := l.Apply(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	vm.handshakes[v.Id] = time.Now().Unix()
	// Now required: the tunnel is still up, debian is not closed.
	v.Uses[0].Required = true
	if err := l.Apply(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	if v.Link != "on" || l.Plan([]*agentv1.Vpn{v}).Environments[0].Closed {
		t.Fatalf("link %s after a change of its use", v.Link)
	}
	// Another key: a new session, connecting until the VM tells.
	v.PeerKey = testKey(3)
	if err := l.Apply(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	if v.Link != "connecting" {
		t.Fatalf("link %s with another key", v.Link)
	}
}

// A tunnel of IKEv2 goes to the VPN VM with the account of the person and
// no key; its server is reached on its port and on 4500 alone; without the
// VM it is refused, never mounted on the computer.
func TestIKEv2InTheVM(t *testing.T) {
	vm := &fakeVM{handshakes: map[string]int64{}}
	l := &Linux{Environments: []string{"debian", "ubuntu"}, VM: vm, Firewall: &fakeFirewall{},
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	v := &agentv1.Vpn{Id: "010203040506", Name: "Siège", Policy: "siege", Endpoint: "vpn.atelier.example:500", AllowedIps: []string{"10.0.0.0/8"},
		Ikev2: &agentv1.Ikev2{ServerId: "vpn.atelier.example", Ca: testCA, Identity: "marie", Password: "secret",
			Algorithms: &agentv1.IkeAlgorithms{Ike: []string{"aes256gcm16-prfsha256-ecp256"}, Esp: []string{"aes256gcm16"}, Signatures: []string{"ecdsa-256-sha256"}}},
		Uses: []*agentv1.Use{{Environment: "ubuntu", Required: true}}}
	if err := Validate(v); err != nil {
		t.Fatal(err)
	}
	if err := l.Apply(context.Background(), []*agentv1.Vpn{v}); err != nil {
		t.Fatal(err)
	}
	tunnel := vm.config.GetTunnels()[0]
	if tunnel.Kind != vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2 || string(tunnel.Ikev2.GetPassword()) != "secret" || len(tunnel.PrivateKey) != 0 || len(tunnel.Addresses) != 0 {
		t.Fatalf("tunnel %v", tunnel)
	}
	if i := tunnel.Ikev2; len(i.IkeAlgorithms) != 1 || len(i.EspAlgorithms) != 1 || len(i.Signatures) != 1 {
		t.Fatalf("algorithms not given to the VM: %v", tunnel)
	}
	if got := serversOf(l.Plan([]*agentv1.Vpn{v})); !slices.Equal(got, []string{"10.203.255.16 198.51.100.7:500", "10.203.255.16 198.51.100.7:4500"}) {
		t.Fatalf("servers %v", got)
	}
	// Refused by its server: failed at once, saying why; a server that does
	// not answer, only after its time, as for WireGuard.
	if err := l.Refresh(context.Background(), []*agentv1.Vpn{v}); err != nil || v.Link != "connecting" {
		t.Fatalf("link %s %v", v.Link, err)
	}
	vm.failures = map[string]vpnvmv1.TunnelFailure{v.Id: vpnvmv1.TunnelFailure_TUNNEL_FAILURE_REFUSED}
	if err := l.Refresh(context.Background(), []*agentv1.Vpn{v}); err != nil || v.Link != "failed" || v.Failure != "Le serveur a refusé la connexion : vérifiez l’identifiant, le mot de passe et le nom du serveur." {
		t.Fatalf("refused: %s %q %v", v.Link, v.Failure, err)
	}
	vm.failures[v.Id] = vpnvmv1.TunnelFailure_TUNNEL_FAILURE_ALGORITHMS
	if err := l.Refresh(context.Background(), []*agentv1.Vpn{v}); err != nil || v.Link != "failed" || v.Failure != algorithmsFailure {
		t.Fatalf("algorithms: %s %q %v", v.Link, v.Failure, err)
	}
	vm.failures[v.Id] = vpnvmv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER
	if err := l.Refresh(context.Background(), []*agentv1.Vpn{v}); err != nil || v.Link != "connecting" {
		t.Fatalf("no answer yet: %s %v", v.Link, err)
	}
	vm.handshakes[v.Id] = time.Now().Unix()
	if err := l.Refresh(context.Background(), []*agentv1.Vpn{v}); err != nil || v.Link != "on" || v.Failure != "" {
		t.Fatalf("up: %s %q %v", v.Link, v.Failure, err)
	}
}

// serversOf are the servers of p, each after the address it is reached from.
func serversOf(p *fwvmv1.Plan) []string {
	var out []string
	for _, s := range p.TunnelServers {
		out = append(out, s.Source+" "+s.Endpoint)
	}
	return out
}
