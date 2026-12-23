package desktop

import (
	"reflect"
	"slices"
	"testing"

	"github.com/osixia/atoll/contracts/ikealgo"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

// « Utiliser aussi pour cet ordinateur » takes the server and the settings
// of the network, never a key nor an account, and keeps the address or the
// certificate of the computer only on the same server.
func TestComputerVPNFrom(t *testing.T) {
	algorithms := &ikealgo.Algorithms{IKE: []string{"aes256gcm16-prfsha256-ecp256"}, ESP: []string{"aes256gcm16"}}
	state := agentclient.State{
		Configs: []agentclient.Config{{ID: "c1", Name: "Accès", Endpoint: "vpn.example.org:51820", PeerKey: "server", PublicKey: "person", Keepalive: 25, Place: "p1"},
			{ID: "c2", Name: "IPsec", Endpoint: "ipsec.example.org:500", AllowedIPs: []string{"10.0.0.0/8"}, IKEv2: &agentclient.IKEv2{ServerID: "ipsec.example.org", Identity: "lucie", CA: "authority", Algorithms: algorithms}}},
		Places: []agentclient.Place{{ID: "p1", Name: "Maison", AllowedIPs: []string{"0.0.0.0/0"}, DNS: []string{"10.8.0.1"}}},
	}
	had := &policy.ComputerVPN{Type: policy.VPNWireGuard, Endpoint: "vpn.example.org:51820", ServerKey: "server", Addresses: []string{"10.8.0.12/32"}}
	v, err := computerVPNFrom(state, "p1", had)
	if err != nil {
		t.Fatal(err)
	}
	if v.Name != "Maison" || v.Type != policy.VPNWireGuard || v.Endpoint != "vpn.example.org:51820" || v.ServerKey != "server" || !slices.Equal(v.AllowedIPs, []string{"0.0.0.0/0"}) || v.Keepalive != 25 || !slices.Equal(v.Addresses, []string{"10.8.0.12/32"}) {
		t.Fatalf("network %+v", v)
	}
	had.ServerKey = "another"
	if v, _ := computerVPNFrom(state, "c1", had); len(v.Addresses) != 0 {
		t.Fatal("address kept on another server")
	}
	// Of IPsec, from one the person uses by account: the account stays theirs.
	v, err = computerVPNFrom(state, "c2", had)
	if err != nil || !reflect.DeepEqual(v, policy.ComputerVPN{Name: "IPsec", Type: policy.VPNIKEv2, Endpoint: "ipsec.example.org:500",
		ServerID: "ipsec.example.org", CA: "authority", Algorithms: algorithms, AllowedIPs: []string{"10.0.0.0/8"}}) {
		t.Fatalf("IKEv2: %+v %v", v, err)
	}
	v.Certificate = "certificate"
	if again, _ := computerVPNFrom(state, "c2", &v); again.Certificate != "certificate" {
		t.Fatal("certificate lost on the same server")
	}
	v.ServerID = "another.example.org"
	if again, _ := computerVPNFrom(state, "c2", &v); again.Certificate != "" {
		t.Fatal("certificate kept on another server")
	}
	if _, err := computerVPNFrom(state, "gone", nil); err != errComputerVPNUnknown {
		t.Fatalf("unknown: %v", err)
	}
}
