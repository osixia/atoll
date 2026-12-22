package vpn

import (
	"path/filepath"
	"slices"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The private network of the computer, from its configuration: before any
// vault opens, the computer goes out by it alone, its uses in the space of
// a person without effect, and nobody gives it direct Internet back; its
// private key never leaves in a response.
func TestComputerNetwork(t *testing.T) {
	d := &policyDriver{}
	s, err := Open(filepath.Join(t.TempDir(), "vpns.pb"), []string{"debian", HostEnvironment}, d)
	if err != nil {
		t.Fatal(err)
	}
	s.HostBehind = true
	net := &ComputerNet{Name: "Siège", Endpoint: "vpn.example.org:51820", ServerKey: testKey(2), AllowedIPs: []string{"0.0.0.0/0"},
		DNS: []string{"10.8.0.1"}, SetBy: "par l’administrateur"}
	s.Computer = func() *ComputerNet { return net }

	// Without its key nor its address, it waits: no tunnel, yet the
	// computer is kept within its tunnels.
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.find(ComputerVPNID) != nil || !slices.Contains(d.only, HostEnvironment) {
		t.Fatalf("waiting: effective %v, tunnels only %v", s.effective, d.only)
	}
	r := s.Snapshot()
	if i := slices.IndexFunc(r.Vpns, func(v *agentv1.Vpn) bool { return v.Id == ComputerVPNID }); i < 0 || r.Vpns[i].PublicKey != "" || r.Vpns[i].Link != "off" {
		t.Fatalf("waiting connection in the response: %v", r.Vpns)
	}

	net.PrivateKey, net.Addresses = testKey(1), []string{"10.8.0.12/32"}
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	e := s.find(ComputerVPNID)
	if e == nil || !Required(e, HostEnvironment) || e.Idle || e.PrivateKey != testKey(1) {
		t.Fatalf("connection of the computer %v", e)
	}
	r = s.Snapshot()
	i := slices.IndexFunc(r.Vpns, func(v *agentv1.Vpn) bool { return v.Id == ComputerVPNID })
	if i < 0 || r.Vpns[i].PrivateKey != "" || r.Vpns[i].PublicKey == "" || !slices.Contains(r.TunnelsOnly, HostEnvironment) {
		t.Fatalf("response %v", r)
	}

	// Direct Internet is not given back, whoever asks.
	refused := s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_TUNNELS_ONLY, Environment: HostEnvironment})
	if refused.Error != "Cet ordinateur ne sort que par son réseau privé, fixé par l’administrateur." {
		t.Fatalf("refusal %q", refused.Error)
	}

	// A connection of the person given to the computer is without effect.
	v := testVPN()
	v.Uses = []*agentv1.Use{{Environment: HostEnvironment, Required: true}, {Environment: "debian", Required: true}}
	if r := s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: v}); r.Error != "" {
		t.Fatal(r.Error)
	}
	s.state.Vpns[0].Uses = v.Uses
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, e := range s.effective {
		if e.Id != ComputerVPNID && slices.ContainsFunc(e.Uses, hostUse) {
			t.Fatalf("a connection of the person carries the computer: %v", e)
		}
	}

	// No longer given: the computer goes back to what was chosen, the
	// connection of the person carrying it again.
	net = nil
	if err := s.PolicyChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.find(ComputerVPNID) != nil || slices.Contains(d.only, HostEnvironment) {
		t.Fatalf("no longer given: %v %v", s.effective, d.only)
	}
	if !slices.ContainsFunc(s.effective, func(e *agentv1.Vpn) bool { return Required(e, HostEnvironment) }) {
		t.Fatal("the use of the computer by the person did not come back")
	}
}

// No connection of the person takes the identifier of the computer.
func TestComputerVPNIDReserved(t *testing.T) {
	if validID(ComputerVPNID) {
		t.Fatal("the identifier of the computer is valid for the state")
	}
}
