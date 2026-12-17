package vpn

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type linksDriver struct {
	fakeDriver
	set map[int]string
}

func (d *linksDriver) SetEnvironment(index int, id string) { d.set[index] = id }

// An islet added gets its link; removed, the network forgets it entirely
// and frees its link.
func TestAddAndRemoveEnvironment(t *testing.T) {
	d := &linksDriver{set: map[int]string{}}
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian"}, d)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.AddEnvironment(ctx, "islet-1", 5); err != nil || d.set[5] != "islet-1" {
		t.Fatalf("added: %v %v", err, d.set)
	}
	if s.AddEnvironment(ctx, "islet-1", 6) == nil {
		t.Fatal("added twice")
	}
	if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); r.EnvironmentTaps["islet-1"] != Tap(5) {
		t.Fatalf("tap %q", r.EnvironmentTaps["islet-1"])
	}
	id := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()}).Vpns[0].Id
	s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: "islet-1", Required: true}, {Environment: "debian"}}})
	s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_LOCAL_NETWORK, Environment: "islet-1", Enabled: true})
	s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: "islet-1", Enabled: true})
	if err := s.RemoveEnvironment(ctx, "islet-1"); err != nil {
		t.Fatal(err)
	}
	r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if _, ok := r.EnvironmentTaps["islet-1"]; ok || slices.Contains(r.LocalNetwork, "islet-1") || slices.Contains(r.TunnelsOnly, "islet-1") || d.set[5] != "" {
		t.Fatalf("not forgotten: %v %v %v %v", r.EnvironmentTaps, r.LocalNetwork, r.TunnelsOnly, d.set)
	}
	if uses := r.Vpns[0].Uses; len(uses) != 1 || uses[0].Environment != "debian" {
		t.Fatalf("uses %v", uses)
	}
}

// The list of links grows to the index trusted, and shrinks back without
// a hole at its end.
func TestSetEnvironment(t *testing.T) {
	l := &Linux{Environments: []string{"debian", "ubuntu"}}
	l.SetEnvironment(5, "islet-1")
	if len(l.Environments) != 6 || l.Environments[5] != "islet-1" || l.Environments[3] != "" {
		t.Fatalf("%q", l.Environments)
	}
	l.SetEnvironment(5, "")
	if !slices.Equal(l.Environments, []string{"debian", "ubuntu"}) {
		t.Fatalf("%q", l.Environments)
	}
}

type mediaDriver struct {
	fakeDriver
	noWired, noWifi []string
}

func (d *mediaDriver) SetMedia(noWired, noWifi []string) { d.noWired, d.noWifi = noWired, noWifi }

// An islet added is kept from the cable or the Wi-Fi the policy refuses it
// from its first plan, not only at the next change.
func TestAddEnvironmentAppliesImposedMedia(t *testing.T) {
	d := &mediaDriver{}
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian"}, d)
	if err != nil {
		t.Fatal(err)
	}
	s.Bounds = func(env string) Bound { return Bound{NoWired: env == "islet-1", NoWiFi: env == "islet-1"} }
	if err := s.AddEnvironment(context.Background(), "islet-1", 5); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(d.noWired, "islet-1") || !slices.Contains(d.noWifi, "islet-1") {
		t.Fatalf("media %q %q", d.noWired, d.noWifi)
	}
}
