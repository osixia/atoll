package desktop

import (
	"slices"
	"testing"

	"github.com/osixia/atoll/ui/internal/agentclient"
)

// « Utiliser aussi pour cet ordinateur » takes the server and the settings
// of the network, never a key, and keeps the address of the computer only
// on the same server.
func TestComputerVPNFrom(t *testing.T) {
	state := agentclient.State{
		Configs: []agentclient.Config{{ID: "c1", Name: "Accès", Endpoint: "vpn.example.org:51820", PeerKey: "server", PublicKey: "person", Keepalive: 25, Place: "p1"},
			{ID: "c2", Name: "IPsec", Endpoint: "ipsec.example.org:500", IKEv2: &agentclient.IKEv2{}}},
		Places:   []agentclient.Place{{ID: "p1", Name: "Maison", AllowedIPs: []string{"0.0.0.0/0"}, DNS: []string{"10.8.0.1"}}},
		Computer: &agentclient.ComputerNetwork{Endpoint: "vpn.example.org:51820", PeerKey: "server"},
	}
	v, err := computerVPNFrom(state, "p1", []string{"10.8.0.12/32"})
	if err != nil {
		t.Fatal(err)
	}
	if v.Name != "Maison" || v.Endpoint != "vpn.example.org:51820" || v.ServerKey != "server" || !slices.Equal(v.AllowedIPs, []string{"0.0.0.0/0"}) || v.Keepalive != 25 || !slices.Equal(v.Addresses, []string{"10.8.0.12/32"}) {
		t.Fatalf("network %+v", v)
	}
	state.Computer.PeerKey = "another"
	if v, _ := computerVPNFrom(state, "c1", []string{"10.8.0.12/32"}); len(v.Addresses) != 0 {
		t.Fatal("address kept on another server")
	}
	if _, err := computerVPNFrom(state, "c2", nil); err != errComputerVPNIKEv2 {
		t.Fatalf("IKEv2: %v", err)
	}
	if _, err := computerVPNFrom(state, "gone", nil); err != errComputerVPNUnknown {
		t.Fatalf("unknown: %v", err)
	}
}
