package vpn

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// headOffice is a network of the organisation that carries everything, by
// the account of the person.
func headOffice(s *Service) *[]Given {
	given := &[]Given{{Key: "siege", Name: "Siège", Endpoint: "vpn.example.org:500", AllowedIPs: []string{"0.0.0.0/0"}, DNS: []string{"10.0.0.1"},
		IKEv2: &GivenIKEv2{ServerID: "vpn.example.org", CA: testCA}}}
	s.Given = func() []Given { return *given }
	return given
}

func login(t *testing.T, s *Service, identity, password string) *agentv1.Response {
	t.Helper()
	return ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORG_VPN_LOGIN, Id: "siege", VpnIdentity: identity, VpnPassword: password})
}

// whole is where every destination of env goes: into its tunnels, nowhere,
// or directly.
func whole(s *Service, env string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := &Linux{Environments: s.environments, Upstream: func() ([]string, []string) { return nil, nil }}
	e := l.Plan(s.vpns()).Environments[slices.Index(s.environments, env)]
	switch {
	case slices.Contains(e.Open, "0.0.0.0/0"):
		return "tunnel"
	case slices.Contains(e.Shut, "0.0.0.0/0"):
		return "nowhere"
	}
	return "direct"
}

// A network of the organisation that waits for an account or an enrolment
// is a tunnel down: nothing it carries goes out directly, and the choices
// made with it stay, whether it is given, forgotten, changed by the policy
// or read again.
func TestWaitingNetworkIsATunnelDown(t *testing.T) {
	s := testService(t, AllRights)
	given := headOffice(s)
	files := dirFiles{t.TempDir()}
	if err := s.Reload(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	check := func(when string, waits bool) {
		t.Helper()
		r := s.Snapshot()
		if p := r.Places[0]; p.PolicyPending != waits || p.Idle || (p.Link == "on") == waits || len(p.Uses) != 2 {
			t.Fatalf("%s: %v", when, p)
		}
		if !slices.Equal(r.TunnelsOnly, []string{"debian"}) || closedNow(t, s, "debian") != waits {
			t.Fatalf("%s: debian no longer kept within its networks: %v", when, r.TunnelsOnly)
		}
		want := "tunnel"
		if waits {
			want = "nowhere"
		}
		if d, u := whole(s, "debian"), whole(s, "ubuntu"); d != want || u != want {
			t.Fatalf("%s: goes out %s and %s, not %s", when, d, u, want)
		}
	}
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: s.Snapshot().Places[0].Id,
		Uses: []*agentv1.Use{{Environment: "debian", Required: true}, {Environment: "ubuntu", On: true}}})
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: "debian", Enabled: true})
	check("never given", true)
	login(t, s, "lucie", "secret")
	check("given", false)
	login(t, s, "", "")
	check("forgotten", true)
	if err := s.Reload(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	check("space opened again", true)
	login(t, s, "lucie", "secret")
	check("given again", false)
	account := (*given)[0].IKEv2
	(*given)[0].IKEv2, (*given)[0].ServerKey = nil, testKey(3)
	if err := s.Reload(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	check("turned into WireGuard", true)
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: "siege", VpnAddresses: []string{"10.8.0.12/32"}})
	check("enrolled", false)
	(*given)[0].IKEv2, (*given)[0].ServerKey = &GivenIKEv2{ServerID: account.ServerID, CA: account.CA, Computer: true}, ""
	if err := s.Reload(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	check("waiting for its certificate", true)
	// Taken away by the policy, it is no longer a network of these islets.
	*given = nil
	if err := s.Reload(t.Context(), files); err != nil {
		t.Fatal(err)
	}
	if r := s.Snapshot(); len(r.Places) != 0 || len(r.TunnelsOnly) != 0 || whole(s, "debian") != "direct" {
		t.Fatalf("still there without the policy: %v", r)
	}
}

// A network of the person that does not go with one that waits is refused
// at once on the same islet, not once the account is given.
func TestWaitingNetworkGoesWithTheOthers(t *testing.T) {
	s := testService(t, AllRights)
	headOffice(s)
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: s.state.Places[0].Id, Uses: []*agentv1.Use{{Environment: "debian", On: true}}})
	id := ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()}).Vpns[1].Id
	if s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: "debian", On: true}}}).Error == "" {
		t.Fatal("given to an islet whose other network carries everything")
	}
	ask(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: "ubuntu", On: true}}})
}

// The engines never prepare the tunnel of a connection that waits, nor try
// it again: the account forgotten, it leaves the VPN VM at once, and what
// it carries stays closed.
func TestWaitingTunnelNeverPrepared(t *testing.T) {
	ctx := context.Background()
	v := testVPN()
	v.Id, v.Enabled, v.Policy = "010203040506", true, "bureau"
	v.Uses = []*agentv1.Use{{Environment: "debian", Required: true}}
	vm := &fakeVM{handshakes: map[string]int64{v.Id: time.Now().Unix()}}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: &fakeFirewall{}, Resolve: testResolve,
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil }}
	l.SetTunnelsOnly([]string{"debian"})
	vpns := []*agentv1.Vpn{v}
	if err := l.Apply(ctx, vpns); err != nil || len(vm.config.GetTunnels()) != 1 || v.Link != "on" {
		t.Fatalf("enrolled: %v, %v, link %q", err, vm.config.GetTunnels(), v.Link)
	}
	v.Addresses = nil
	if err := l.Apply(ctx, vpns); err != nil {
		t.Fatal(err)
	}
	for _, when := range []string{"applied", "refreshed"} {
		if len(vm.config.GetTunnels()) != 0 || v.Link != "off" || v.Failure != "" || !l.Plan(vpns).Environments[0].Closed {
			t.Fatalf("%s: %v, link %q %q", when, vm.config.GetTunnels(), v.Link, v.Failure)
		}
		if err := l.Refresh(ctx, vpns); errors.Is(err, errNeedsApply) || err != nil {
			t.Fatal(err)
		}
	}
}
