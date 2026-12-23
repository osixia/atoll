package agentclient

import (
	"slices"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The private network of the computer comes by its own field: a state and a
// tunnel of the computer, never a connection of the person.
func TestComputerNetwork(t *testing.T) {
	c := &Client{}
	c.publish(0, &agentv1.Response{Vpns: []*agentv1.Vpn{{Id: "0a1b2c3d4e5f", Name: "Maison"}}, ComputerVpn: &agentv1.Vpn{Name: "Siège", AllowedIps: []string{"0.0.0.0/0"},
		Link: "failed", Failure: "Le serveur ne répond pas.", Uses: []*agentv1.Use{{Environment: "_host", Required: true}}}}, nil)
	state, tunnels := c.Snapshot()
	if n := state.Computer; n == nil || n.Name != "Siège" || n.Link != "failed" || !slices.Equal(n.AllowedIPs, []string{"0.0.0.0/0"}) || len(state.Configs) != 1 {
		t.Fatalf("state %+v", state)
	}
	if len(tunnels) != 2 || tunnels[1].ID != state.Computer.ID || !tunnels[1].Active("_host") || tunnels[1].Failure == "" {
		t.Fatalf("tunnels %+v", tunnels)
	}
	c.publish(0, &agentv1.Response{}, nil)
	if state, tunnels = c.Snapshot(); state.Computer != nil || len(tunnels) != 0 {
		t.Fatalf("kept once taken back: %+v %v", state, tunnels)
	}
}
