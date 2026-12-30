package vpn

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/osixia/atoll/agent/internal/fwvm"
	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/gate"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// A state of before the private networks is not taken up: its connections
// and what follows from them are dropped, the other settings stay.
func TestOldStateDropped(t *testing.T) {
	a := testVPN()
	a.Id = "010203040506"
	a.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	if err := prepareKeys(a); err != nil {
		t.Fatal(err)
	}
	data, err := proto.Marshal(&agentv1.StoredState{Vpns: []*agentv1.Vpn{a}, TunnelsOnly: []string{"debian"}, LocalNetwork: []string{"ubuntu"}, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "vpns.pb")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, []string{"debian", "ubuntu"}, &fakeDriver{})
	if err != nil {
		t.Fatal(err)
	}
	// The settings of the islets are the person's, in their space: those of
	// a file of the computer are not taken up.
	if len(s.state.Vpns) != 0 || len(s.state.TunnelsOnly) != 0 || len(s.state.LocalNetwork) != 0 || s.state.Version != stateVersion {
		t.Fatalf("state %v", s.state)
	}
}

// Each environment turns its use on or off; the tunnel is up while one is
// active, and a required use cannot be turned off.
func TestTurnOnByEnvironment(t *testing.T) {
	s := testService(t, AllRights)
	ctx := context.Background()
	id := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()}).Vpns[0].Id
	if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: "debian"}, {Environment: "ubuntu", Required: true}}}); r.Error != "" || !r.Vpns[0].Enabled {
		t.Fatalf("a required use leaves the tunnel down: %v", r)
	}
	set := func(env string, on bool) *agentv1.Response {
		return s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ENABLED, Id: id, Environment: env, Enabled: on})
	}
	if set("ubuntu", false).Error == "" {
		t.Fatal("a required use turned off")
	}
	if r := set("debian", true); r.Error != "" || !r.Vpns[0].Uses[0].On {
		t.Fatalf("debian: %v", r)
	}
	if set("windows", true).Error == "" || set("", true).Error == "" {
		t.Fatal("a use of an unknown environment turned on")
	}
	r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: "debian"}}})
	if r.Error != "" || r.Vpns[0].Enabled {
		t.Fatalf("a tunnel no environment uses stays up: %v", r)
	}
}

// An environment is kept within its tunnels only with a connection, and is
// no longer once it has none left.
func TestTunnelsOnly(t *testing.T) {
	s := testService(t, AllRights)
	ctx := context.Background()
	set := func(on bool) *agentv1.Response {
		return s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: "debian", Enabled: on})
	}
	if set(true).Error == "" {
		t.Fatal("kept within no tunnel at all")
	}
	id := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()}).Vpns[0].Id
	s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: "debian", Required: true}}})
	if r := set(true); r.Error != "" || !slices.Equal(r.TunnelsOnly, []string{"debian"}) {
		t.Fatalf("%v", r)
	}
	if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id}); r.Error != "" || len(r.TunnelsOnly) != 0 {
		t.Fatalf("kept within tunnels it no longer has: %v", r)
	}
	locked, _ := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian"}, &fakeDriver{})
	locked.Rights = func() Permissions { return Permissions{Manage: true, Connect: true} }
	if locked.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: "debian"}).Error == "" {
		t.Fatal("changed although the organisation fixed the assignments")
	}
}

// Beside the Internet, a connection without domains of its own answers
// every name while used, never the resolvers of the host; with domains,
// those alone.
func TestNamesBesideTheInternet(t *testing.T) {
	v := testVPN()
	v.DnsDomains = nil
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	if err := ValidateUses([]*agentv1.Vpn{v}, []string{"debian"}, nil); err != nil {
		t.Fatal(err)
	}
	v.Link = "on"
	if e := planOf(t, nil, v); len(e.Dns) != 1 || e.Dns[0].Domain != "." || e.Dns[0].Shut || e.Required {
		t.Fatalf("without domains: %v", e)
	}
	v.Link = "failed"
	if e := planOf(t, nil, v); len(e.Dns) != 1 || !e.Dns[0].Shut {
		t.Fatalf("without domains, down: %v", e)
	}
	s := testService(t, AllRights)
	s.effective = []*agentv1.Vpn{v}
	if ip := routeOf(s, "debian", "wikipedia.org"); ip != "" {
		t.Fatal("a name asked outside a connection without domains that is down")
	}
	v.Link = "on"
	if ip := routeOf(s, "debian", "wikipedia.org"); ip != "10.9.0.1" {
		t.Fatalf("a name not asked to the connection: %s", ip)
	}
	// Turned off, the names go to the resolvers of the host again.
	v.Uses[0].Required = false
	if ip := routeOf(s, "debian", "wikipedia.org"); ip == "" || ip == "10.9.0.1" {
		t.Fatalf("turned off, asked %q", ip)
	}
}

func TestPrivateParts(t *testing.T) {
	for prefix, want := range map[string][]string{
		"10.9.0.0/24":     {"10.9.0.0/24"},
		"198.51.100.0/24": nil,
		"0.0.0.0/0":       {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4", "192.0.0.0/24"},
		"8.0.0.0/5":       {"10.0.0.0/8"},
	} {
		var got []string
		for _, p := range PrivateParts(netip.MustParsePrefix(prefix)) {
			got = append(got, p.String())
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", prefix, got, want)
		}
	}
}

func planOf(t *testing.T, only []string, v *agentv1.Vpn) *fwvmv1.Environment {
	t.Helper()
	l := &Linux{Environments: []string{"debian"}}
	l.SetTunnelsOnly(only)
	return l.Plan([]*agentv1.Vpn{v}).Environments[0]
}

// What an environment does with the destinations of a connection, by its
// use and the state of the tunnel.
func TestPlanByUse(t *testing.T) {
	v := testVPN()
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	v.Link = "failed"
	// Required beside the Internet: down, its destinations and domains are
	// shut, the rest goes on.
	e := planOf(t, nil, v)
	if e.Closed || e.Required || !slices.Equal(e.Shut, []string{"10.9.0.0/24"}) || len(e.Dns) != 1 || !e.Dns[0].Shut {
		t.Fatalf("required beside the Internet: %v", e)
	}
	// Within its tunnels: closed while down.
	if e := planOf(t, []string{"debian"}, v); !e.Closed || !e.Required || e.Dns[len(e.Dns)-1].Domain != "." {
		t.Fatalf("within its tunnels: %v", e)
	}
	// Turned off: its domains and private addresses stay its own.
	v.Uses[0].Required = false
	v.Link = "off"
	if e := planOf(t, nil, v); e.Closed || !slices.Equal(e.Shut, []string{"10.9.0.0/24"}) || len(e.Open) != 0 || len(e.Dns) != 1 || !e.Dns[0].Shut {
		t.Fatalf("turned off: %v", e)
	}
	// Carrying everything, turned off: only the private addresses are shut,
	// the names go to the Internet; on and up, everything goes through it.
	v.AllowedIps = []string{"0.0.0.0/0"}
	v.DnsDomains = nil
	if e := planOf(t, nil, v); len(e.Shut) != 7 || slices.Contains(e.Shut, "0.0.0.0/0") || len(e.Dns) != 0 {
		t.Fatalf("everything turned off: %v", e)
	}
	v.Uses[0].On = true
	v.Link = "on"
	if e := planOf(t, nil, v); !slices.Equal(e.Open, []string{"0.0.0.0/0"}) || len(e.Dns) != 1 || e.Dns[0].Domain != "." || e.Dns[0].Shut {
		t.Fatalf("everything on: %v", e)
	}
}

// The resolver of the host answers what no connection keeps.
func TestDNSByUse(t *testing.T) {
	s := testService(t, AllRights)
	v := testVPN()
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	v.Link = "failed"
	s.effective = []*agentv1.Vpn{v}
	if ip := routeOf(s, "debian", "www.example.org"); ip != "" {
		t.Fatal("a name of the connection asked elsewhere while it is down")
	}
	if ip := routeOf(s, "debian", "wikipedia.org"); ip == "" {
		t.Fatal("beside the Internet, other names are no longer answered")
	}
	s.state.TunnelsOnly = []string{"debian"}
	if ip := routeOf(s, "debian", "wikipedia.org"); ip != "" {
		t.Fatal("within its tunnels, a name asked outside them")
	}
	v.Uses[0].Required = false
	s.state.TunnelsOnly = nil
	v.Link = "on"
	if ip := routeOf(s, "debian", "www.example.org"); ip != "" {
		t.Fatal("a name of a connection turned off asked elsewhere")
	}
}

// The domains of a connection without a server to ask, as a file with its
// DNS in IPv6 only leaves it, are answered nowhere, never by the resolvers
// of the network; the other names go on (ARCHITECTURE.md 9).
func TestDomainsWithoutServer(t *testing.T) {
	s := testService(t, AllRights)
	v := testVPN()
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	s.effective = []*agentv1.Vpn{v}
	for _, link := range []string{"on", "failed"} {
		v.Dns, v.Link = nil, link
		if err := Validate(v); err != nil {
			t.Fatal(err)
		}
		if ip := routeOf(s, "debian", "intranet.example.org"); ip != "" {
			t.Errorf("%s: a name of the connection asked to %s", link, ip)
		}
		if ip := routeOf(s, "debian", "wikipedia.org"); ip != "192.0.2.53" {
			t.Errorf("%s: another name asked to %q", link, ip)
		}
		plan := (&Linux{Environments: []string{"debian"}}).Plan(s.effective)
		if err := fwvm.Validate(plan); err != nil {
			t.Errorf("%s: plan refused: %v", link, err)
		}
	}
	// The first server in IPv4 answers.
	v.Dns, v.Link = []string{"fd00::1", "10.9.0.1"}, "on"
	if ip := routeOf(s, "debian", "intranet.example.org"); ip != "10.9.0.1" {
		t.Errorf("a name of the connection asked to %q", ip)
	}
}

// Too many domains for one environment close it alone: the plan stays one
// the firewall VM accepts for the others.
func TestTooManyDomains(t *testing.T) {
	var vpns []*agentv1.Vpn
	for n := range 3 {
		v := testVPN()
		v.Dns, v.DnsDomains = nil, nil
		for d := range 16 {
			v.DnsDomains = append(v.DnsDomains, fmt.Sprintf("d%d-%d.example.org", n, d))
		}
		v.Uses = []*agentv1.Use{{Environment: "debian", On: true}}
		vpns = append(vpns, v)
	}
	plan := (&Linux{Environments: []string{"debian", "ubuntu"}}).Plan(vpns)
	if err := fwvm.Validate(plan); err != nil {
		t.Fatal(err)
	}
	if !plan.Environments[0].Closed || plan.Environments[1].Closed {
		t.Fatalf("plan %v", plan)
	}
}

// routeOf is where the firewall VM asks the name of env, from the plan the
// service would give it now (gate.PlanRoute): empty when it asks none, the
// resolver of the network 192.0.2.53 beside the tunnels.
func routeOf(s *Service, env, name string) string {
	s.mu.Lock()
	var plan *fwvmv1.Plan
	index := slices.Index(s.environments, env)
	if !s.stopped {
		l := &Linux{Environments: s.environments, NetworkVM: env == HostEnvironment, Upstream: func() ([]string, []string) { return []string{"192.0.2.53"}, nil }}
		l.SetTunnelsOnly(s.tunnelsOnly())
		l.SetCut(s.cut())
		plan = l.Plan(s.effective)
		if env == HostEnvironment {
			index = fwvm.HostIndex
		}
	}
	s.mu.Unlock()
	return gate.PlanRoute(func() *fwvmv1.Plan { return plan }, index)(name).Address
}
