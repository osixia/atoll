package vpn

import (
	"context"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func testPlace() *agentv1.Place {
	return &agentv1.Place{Name: "Réseau du bureau", AllowedIps: []string{"10.20.0.0/16"}, Dns: []string{"10.20.0.1"}, DnsDomains: []string{"bureau.example"}}
}

func call(t *testing.T, s *Service, r *agentv1.Request) *agentv1.Response {
	t.Helper()
	response := s.Call(context.Background(), r)
	if response.Error != "" {
		t.Fatalf("%v: %s", r.Action, response.Error)
	}
	return response
}

// A remote connection that leads to a private network carries its
// destinations, names, page and uses alone; with « Accès sur place », it
// goes directly there when the computer is proved there.
func TestConnectionLeadsToPlace(t *testing.T) {
	s := testService(t, AllRights)
	s.PresenceChoice = true
	place := call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: testPlace()}).Places[0].Id
	v := testVPN()
	v.Place = place
	v.ProbeUrl = "https://ailleurs.example/"
	id := call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v}).Vpns[0].Id
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: place, Uses: []*agentv1.Use{{Environment: "debian", Required: true}}})
	e := s.find(id)
	if e == nil || !slices.Equal(e.AllowedIps, []string{"10.20.0.0/16"}) || !slices.Equal(e.DnsDomains, []string{"bureau.example"}) || len(e.Uses) != 1 || e.ProbeUrl != "" || e.Reach != agentv1.Reach_REACH_UNSPECIFIED || !e.Enabled {
		t.Fatalf("effective %v", e)
	}
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: "ubuntu"}}}); r.Error == "" {
		t.Fatal("a connection that leads to a private network given directly")
	}
	p := testPlace()
	p.Id, p.ProbeUrl, p.OnSite = place, "https://10.20.0.5/", true
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: p})
	if e = s.find(id); e.Reach != agentv1.Reach_REACH_OFFICE_DIRECT || e.ProbeUrl != p.ProbeUrl || len(e.Uses) != 1 {
		t.Fatalf("on site %v", e)
	}
	// A key learned through the tunnel is kept with the network.
	e.ProbeKey = strings.Repeat("ab", 32)
	if !learned(s.state, s.effective) || s.state.Places[0].ProbeKey != e.ProbeKey {
		t.Fatal("learned key not kept with its network")
	}
	other := testVPN()
	other.Name, other.Place = "Autre", place
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: other}); r.Error == "" {
		t.Fatal("two connections lead to the same private network")
	}
	r := s.Snapshot()
	if r.Places[0].Via != id || r.Vpns[0].ProbeUrl != "" {
		t.Fatalf("snapshot %v", r)
	}
}

// A private network has a path, or no use: without remote connection it is
// reached on site only, with a proof that needs no tunnel.
func TestPlacePaths(t *testing.T) {
	s := testService(t, AllRights)
	p := testPlace()
	place := call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: p}).Places[0].Id
	if len(s.effective) != 0 {
		t.Fatalf("a private network without path applied: %v", s.effective)
	}
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: place, Uses: []*agentv1.Use{{Environment: "debian", On: true}}}); r.Error == "" || len(s.state.Places[0].Uses) != 0 {
		t.Fatal("a private network without path given")
	}
	p.Id, p.OnSite, p.ProbeUrl = place, true, "https://10.20.0.5/"
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: p}); r.Error == "" {
		t.Fatal("on site without the network VM")
	}
	s.PresenceChoice = true
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: p}); r.Error == "" {
		t.Fatal("on site without tunnel nor proof given")
	}
	p.ProbeFingerprint = strings.Repeat("ab", 32)
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: p})
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: place, Uses: []*agentv1.Use{{Environment: "debian", On: true}}})
	if e := s.find(place); e == nil || e.Reach != agentv1.Reach_REACH_OFFICE_ONLY || len(e.Uses) != 1 {
		t.Fatalf("on site only %v", e)
	}
}

// Deleting a remote connection takes the uses of its private network when
// it was its only path; deleting the network takes its connection with it,
// the interface showing them as one.
func TestDeletePlaceAndConnection(t *testing.T) {
	s := testService(t, AllRights)
	place := call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: testPlace()}).Places[0].Id
	v := testVPN()
	v.Place, v.AllowedIps, v.Dns, v.DnsDomains = place, nil, nil, nil
	id := call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v}).Vpns[0].Id
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: place, Uses: []*agentv1.Use{{Environment: "debian", On: true}}})
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_DELETE, Id: id})
	if len(s.state.Places[0].Uses) != 0 || len(s.effective) != 0 {
		t.Fatalf("a private network without path kept its uses: %v", s.state.Places[0])
	}
	v = testVPN()
	v.Place = place
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v})
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_DELETE_PLACE, Id: place})
	if len(s.state.Places) != 0 || len(s.state.Vpns) != 0 || len(s.effective) != 0 {
		t.Fatalf("left %v %v", s.state.Places, s.state.Vpns)
	}
}

// A private network and its remote connection are saved together, under
// the name of the network, or not at all.
func TestSaveTogether(t *testing.T) {
	s := testService(t, AllRights)
	v := testVPN()
	v.Name = "Autre nom"
	r := call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v, Place: testPlace()})
	if len(r.Places) != 1 || len(r.Vpns) != 1 || r.Vpns[0].Place != r.Places[0].Id || r.Vpns[0].Name != "Réseau du bureau" {
		t.Fatalf("saved %v", r)
	}
	edit := proto.Clone(s.state.Vpns[0]).(*agentv1.Vpn)
	edit.Endpoint = "autre.example.org:51820"
	bad := proto.Clone(s.state.Places[0]).(*agentv1.Place)
	bad.AllowedIps = []string{"pas une adresse"}
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: edit, Place: bad}); r.Error == "" || s.state.Vpns[0].Endpoint != testVPN().Endpoint {
		t.Fatal("the connection saved without its private network")
	}
}

// Two paths of the whole Internet, or of the same destinations, never
// serve the same environment.
func TestPlaceOverlapsConnection(t *testing.T) {
	s := testService(t, AllRights)
	place := call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: &agentv1.Place{Name: "Siège", AllowedIps: []string{"0.0.0.0/0"}}}).Places[0].Id
	v := testVPN()
	v.Place = place
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v})
	privacy := testVPN()
	privacy.Name, privacy.AllowedIps, privacy.Dns, privacy.DnsDomains = "Protection", []string{"0.0.0.0/0"}, nil, nil
	other := call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: privacy}).Vpns[1].Id
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: place, Uses: []*agentv1.Use{{Environment: "debian", On: true}}})
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: other, Uses: []*agentv1.Use{{Environment: "debian", On: true}}}); r.Error == "" {
		t.Fatal("two paths of the whole Internet for one environment")
	}
}

// A private network made of a connection takes its destinations, names and
// uses: its islets keep the same access.
func TestNewPlaceFromConnection(t *testing.T) {
	s := testService(t, AllRights)
	id := call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN()}).Vpns[0].Id
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: "debian", Required: true}}})
	v := proto.Clone(s.state.Vpns[0]).(*agentv1.Vpn)
	r := call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v, NewPlace: "Réseau du bureau"})
	if len(r.Places) != 1 || r.Vpns[0].Place != r.Places[0].Id || len(r.Vpns[0].Uses) != 0 || len(r.Places[0].Uses) != 1 || !slices.Equal(r.Places[0].AllowedIps, testVPN().AllowedIps) || r.Places[0].Via != id {
		t.Fatalf("new private network %v", r)
	}
	if e := s.find(id); e == nil || len(e.Uses) != 1 || !e.Enabled {
		t.Fatalf("effective %v", e)
	}
	v = proto.Clone(s.state.Vpns[0]).(*agentv1.Vpn)
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v, NewPlace: "Autre"}); r.Error == "" || len(s.state.Places) != 1 {
		t.Fatal("a second private network made for a connection that leads to one")
	}
}

// A tunnel goes down while no running environment uses it, and up again
// when one starts; until told, every environment runs, and the computer
// always does.
func TestIdleWithoutRunningEnvironment(t *testing.T) {
	s := testService(t, AllRights)
	id := call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN(), Place: testPlace()}).Places[0].Id
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: "debian", On: true}, {Environment: "ubuntu", Required: true}}})
	e := func() *agentv1.Vpn { return s.find(s.state.Vpns[0].Id) }
	if e().Idle || s.Snapshot().RunningKnown {
		t.Fatal("idle before the interface told which environments run")
	}
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_RUNNING})
	if !e().Idle || !e().Enabled || !s.Snapshot().Places[0].Idle {
		t.Fatalf("not idle without running environment: %v", e())
	}
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_RUNNING, Running: []string{"ubuntu"}})
	if e().Idle {
		t.Fatal("idle while a running environment requires it")
	}
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_RUNNING, Running: []string{"inconnu"}})
	if !e().Idle {
		t.Fatal("an unknown environment taken as running")
	}
}

// An environment kept from the network by cable and by Wi-Fi uses no
// tunnel, running or not.
func TestIdleWithoutCableNorWifi(t *testing.T) {
	s := testService(t, AllRights)
	s.MediaChoice = true
	id := call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: testVPN(), Place: testPlace()}).Places[0].Id
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_USES, Id: id, Uses: []*agentv1.Use{{Environment: "debian", On: true}}})
	e := func() *agentv1.Vpn { return s.find(s.state.Vpns[0].Id) }
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_WIRED, Environment: "debian"})
	if e().Idle {
		t.Fatal("idle with the Wi-Fi left")
	}
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_WIFI, Environment: "debian"})
	if !e().Idle {
		t.Fatal("a tunnel up for an environment without cable nor Wi-Fi")
	}
	call(t, s, &agentv1.Request{Action: agentv1.Action_ACTION_SET_WIFI, Environment: "debian", Enabled: true})
	if e().Idle {
		t.Fatal("still idle with the Wi-Fi back")
	}
}
