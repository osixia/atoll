package vpn

import (
	"context"
	"slices"
	"testing"

	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type policyDriver struct {
	fakeDriver
	local, only, cut, wired, wifi []string
}

func (d *policyDriver) SetLocal(ids []string)         { d.local = ids }
func (d *policyDriver) SetTunnelsOnly(ids []string)   { d.only = ids }
func (d *policyDriver) SetCut(ids []string)           { d.cut = ids }
func (d *policyDriver) SetMedia(wired, wifi []string) { d.wired, d.wifi = wired, wifi }

func TestIsletProposalsAndPersonalChoices(t *testing.T) {
	s := testService(t, AllRights)
	d := &policyDriver{}
	s.driver = d
	var proposal Bound
	p := &proposal.Proposed
	p.Capture, p.Local, p.TunnelsOnly, p.NoNetwork, p.NoWired, p.NoWiFi = true, true, true, true, true, true
	apply := func(b Bound) {
		t.Helper()
		s.Bounds = func(id string) Bound {
			if id == "debian" {
				return b
			}
			return Bound{}
		}
		if err := s.PolicyChanged(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	check := func(capture, local, only, cut, wired, wifi bool) {
		t.Helper()
		r := s.Snapshot()
		assert := func(name string, want bool, lists ...[]string) {
			t.Helper()
			for _, list := range lists {
				if (want && !slices.Equal(list, []string{"debian"})) || (!want && len(list) != 0) {
					t.Fatalf("%s: %v, want debian=%t", name, list, want)
				}
			}
		}
		assert("capture", capture, r.CaptureAllowed)
		assert("local", local, r.LocalNetwork, d.local)
		assert("tunnels only", only, r.TunnelsOnly, d.only)
		assert("cut", cut, r.NoNetwork, d.cut)
		assert("no wired", wired, r.NoWired, d.wired)
		assert("no Wi-Fi", wifi, r.NoWifi, d.wifi)
	}
	apply(proposal)
	check(true, true, true, true, true, true)
	apply(Bound{})
	check(false, false, false, false, false, false)
	apply(proposal)
	s.CaptureChoice, s.MediaChoice = true, true
	choose := func(a agentv1.Action, on bool) {
		t.Helper()
		r := s.Call(t.Context(), &agentv1.Request{Action: a, Environment: "debian", Enabled: on})
		if r.Error != "" {
			t.Fatal(a, r.Error)
		}
	}
	choose(agentv1.Action_ACTION_SET_CAPTURE, false)
	choose(agentv1.Action_ACTION_SET_WIFI, true)
	check(false, true, true, true, true, false)
	choose(agentv1.Action_ACTION_SET_LOCAL_NETWORK, false)
	choose(agentv1.Action_ACTION_SET_TUNNELS_ONLY, false)
	choose(agentv1.Action_ACTION_SET_ISLET_NETWORK, true)
	choose(agentv1.Action_ACTION_SET_WIRED, true)
	check(false, false, false, false, false, false)
	reopened, err := Open(s.path, s.environments, d)
	if err != nil {
		t.Fatal(err)
	}
	s = reopened
	apply(Bound{NoNetwork: true, NoWired: true, NoWiFi: true, TunnelsOnly: true})
	check(false, false, true, true, true, true)
	apply(proposal)
	check(false, false, false, false, false, false)
	if err := s.RemoveEnvironment(t.Context(), "debian"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddEnvironment(t.Context(), "debian", 0); err != nil {
		t.Fatal(err)
	}
	check(true, true, true, true, true, true)
}

func TestStoredPersonalChoicesAndConflictingRefusals(t *testing.T) {
	s := testService(t, AllRights)
	all := []string{"debian", "ubuntu"}
	state := &agentv1.StoredState{
		Version: stateVersion, CaptureAllowed: slices.Clone(all), LocalNetwork: slices.Clone(all), NoNetwork: slices.Clone(all),
		ChosenDefaults: map[string]*agentv1.IsletNetworkDefaults{
			"ubuntu": {CaptureDenied: true, LocalDenied: true, NetworkAllowed: true},
			"gone":   {CaptureDenied: true},
		},
	}
	if err := s.take(state); err != nil {
		t.Fatal(err)
	}
	r := s.Snapshot()
	if !slices.Equal(r.CaptureAllowed, []string{"debian"}) || !slices.Equal(r.LocalNetwork, []string{"debian"}) ||
		!slices.Equal(r.NoNetwork, all) || len(s.state.ChosenDefaults) != 1 {
		t.Fatal("lost an existing choice or ignored a conflicting refusal")
	}
}

func TestProposedAccessNeedsReadableChoices(t *testing.T) {
	s := testService(t, AllRights)
	s.Bounds = func(id string) (b Bound) {
		b.Proposed.Capture, b.Proposed.Local, b.Proposed.NoNetwork = true, true, true
		return b
	}
	files := dirFiles{t.TempDir()}
	if err := files.Write(personalFile, []byte{0xff}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []personaldir.Files{personaldir.Closed{}, files} {
		if err := s.Reload(t.Context(), f); err != nil {
			t.Fatal(err)
		}
		r := s.Snapshot()
		if len(r.CaptureAllowed) != 0 || len(r.LocalNetwork) != 0 || len(r.NoNetwork) != 2 {
			t.Fatal("unreadable preferences granted access or removed the proposed cut")
		}
	}
}

// What the policy imposes bounds the choices of the person, from the first
// response, without erasing them: they come back when it no longer
// imposes it; a choice it does not let her make is refused.
func TestBoundsKeepTheChoicesWithinThePolicy(t *testing.T) {
	s := testService(t, AllRights)
	s.CaptureChoice = true
	call := func(action agentv1.Action, env string, on bool) *agentv1.Response {
		return s.Call(context.Background(), &agentv1.Request{Action: action, Environment: env, Enabled: on})
	}
	for _, a := range []agentv1.Action{agentv1.Action_ACTION_SET_CAPTURE, agentv1.Action_ACTION_SET_LOCAL_NETWORK} {
		if r := call(a, "debian", true); r.Error != "" {
			t.Fatal(r.Error)
		}
	}
	imposed := Bound{NoCapture: true, NoLocal: true, TunnelsOnly: true}
	s.Bounds = func(env string) Bound {
		if env == "debian" {
			return imposed
		}
		return Bound{}
	}
	if err := s.PolicyChanged(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := s.Snapshot()
	if len(r.CaptureAllowed) != 0 || len(r.LocalNetwork) != 0 || !slices.Equal(r.TunnelsOnly, []string{"debian"}) {
		t.Fatalf("not bounded: %v %v %v", r.CaptureAllowed, r.LocalNetwork, r.TunnelsOnly)
	}
	if call(agentv1.Action_ACTION_SET_CAPTURE, "debian", true).Error == "" || call(agentv1.Action_ACTION_SET_LOCAL_NETWORK, "debian", true).Error == "" ||
		call(agentv1.Action_ACTION_SET_TUNNELS_ONLY, "debian", false).Error == "" {
		t.Fatal("an imposed choice changed")
	}
	if r := call(agentv1.Action_ACTION_SET_CAPTURE, "ubuntu", true); r.Error != "" || !slices.Equal(r.CaptureAllowed, []string{"ubuntu"}) {
		t.Fatalf("another islet bounded: %v %v", r.Error, r.CaptureAllowed)
	}
	imposed = Bound{}
	s.PolicyChanged(context.Background())
	r = s.Snapshot()
	if !slices.Equal(r.CaptureAllowed, []string{"debian", "ubuntu"}) || !slices.Equal(r.LocalNetwork, []string{"debian"}) || len(r.TunnelsOnly) != 0 {
		t.Fatalf("choices lost: %v %v %v", r.CaptureAllowed, r.LocalNetwork, r.TunnelsOnly)
	}
}

// Before any refresh, the bounds are read at the first use: never open for
// want of a read.
func TestBoundsReadAtFirstUse(t *testing.T) {
	s := testService(t, AllRights)
	s.CaptureChoice = true
	s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_CAPTURE, Environment: "debian", Enabled: true})
	s.bounds = nil
	s.Bounds = func(string) Bound { return Bound{NoCapture: true} }
	if r := s.Snapshot(); len(r.CaptureAllowed) != 0 {
		t.Fatalf("open before a read: %v", r.CaptureAllowed)
	}
}

// A cut islet is closed in the plan, whatever it uses, and asks no name;
// the person gives it back unless the policy imposes it cut, and her cut
// stays when the policy no longer imposes it.
func TestIsletNetworkCut(t *testing.T) {
	l := &Linux{Environments: []string{"debian", "ubuntu"}}
	l.SetCut([]string{"debian"})
	p := l.Plan([]*agentv1.Vpn{})
	if len(p.Environments) != 2 || !p.Environments[0].Closed || p.Environments[1].Closed {
		t.Fatalf("plan %v", p.Environments)
	}
	s := testService(t, AllRights)
	call := func(env string, on bool) *agentv1.Response {
		return s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_ISLET_NETWORK, Environment: env, Enabled: on})
	}
	if r := call("debian", false); r.Error != "" || !slices.Equal(r.NoNetwork, []string{"debian"}) {
		t.Fatalf("cut: %v %v", r.Error, r.NoNetwork)
	}
	if call("unknown", false).Error == "" || call(HostEnvironment, false).Error == "" {
		t.Fatal("an unknown environment cut")
	}
	reopened, err := Open(s.path, s.environments, &fakeDriver{})
	if err != nil || !slices.Equal(reopened.Snapshot().NoNetwork, []string{"debian"}) {
		t.Fatalf("cut not kept: %v", err)
	}
	s.Bounds = func(env string) Bound { return Bound{NoNetwork: env == "ubuntu"} }
	s.PolicyChanged(context.Background())
	if r := call("ubuntu", true); r.Error == "" || !slices.Equal(r.NoNetwork, []string{"debian", "ubuntu"}) {
		t.Fatalf("given back against the policy: %v %v", r.Error, r.NoNetwork)
	}
	if r := call("debian", true); r.Error != "" || !slices.Equal(r.NoNetwork, []string{"ubuntu"}) {
		t.Fatalf("given back: %v %v", r.Error, r.NoNetwork)
	}
	s.Bounds = nil
	s.PolicyChanged(context.Background())
	if r := s.Snapshot(); len(r.NoNetwork) != 0 {
		t.Fatalf("still cut once the policy no longer imposes it: %v", r.NoNetwork)
	}
}

// The policy keeps an islet from the network by cable, or by Wi-Fi, beside
// the choice of the person, kept for when it no longer does.
func TestBoundsKeepAnIsletFromAMedium(t *testing.T) {
	s := testService(t, AllRights)
	s.MediaChoice = true
	call := func(action agentv1.Action, env string, on bool) *agentv1.Response {
		return s.Call(context.Background(), &agentv1.Request{Action: action, Environment: env, Enabled: on})
	}
	if r := call(agentv1.Action_ACTION_SET_WIFI, "ubuntu", false); r.Error != "" {
		t.Fatal(r.Error)
	}
	imposed := Bound{NoWired: true}
	s.Bounds = func(env string) Bound {
		if env == "debian" {
			return imposed
		}
		return Bound{}
	}
	if err := s.PolicyChanged(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := s.Snapshot(); !slices.Equal(r.NoWired, []string{"debian"}) || !slices.Equal(r.NoWifi, []string{"ubuntu"}) {
		t.Fatalf("not bounded: %v %v", r.NoWired, r.NoWifi)
	}
	if call(agentv1.Action_ACTION_SET_WIRED, "debian", true).Error == "" {
		t.Fatal("an imposed medium given back")
	}
	if r := call(agentv1.Action_ACTION_SET_WIFI, "debian", false); r.Error != "" || !slices.Equal(r.NoWifi, []string{"debian", "ubuntu"}) {
		t.Fatalf("hardening refused: %v %v", r.Error, r.NoWifi)
	}
	imposed = Bound{}
	s.PolicyChanged(context.Background())
	if r := s.Snapshot(); len(r.NoWired) != 0 {
		t.Fatalf("still kept: %v", r.NoWired)
	}
}
