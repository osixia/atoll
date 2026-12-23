package vpn

import (
	"errors"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// A private network of this computer becomes that of the policy: the same
// network, its key, its address and its uses kept, this computer enrolled
// already; a policy refused leaves it as it was; a shared key, or several
// connections, are refused.
func TestAdopt(t *testing.T) {
	s := testService(t, AllRights)
	place := &agentv1.Place{Id: "aaaaaaaaaaaa", Name: "Bureau", AllowedIps: []string{"10.0.0.0/8"}, Dns: []string{"10.0.0.1"},
		Uses: []*agentv1.Use{{Environment: "travail", On: true}}}
	v := &agentv1.Vpn{Id: "bbbbbbbbbbbb", Place: place.Id, Name: "Bureau", Endpoint: "vpn.atelier.example:51820", PeerKey: "EQNsbBSUzaJ9VWLX74cjzW66F1ql6K/mzlrkdk/iI/E=",
		PrivateKey: "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", Addresses: []string{"10.8.0.12/32"}, Keepalive: 25}
	s.state.Places, s.state.Vpns = []*agentv1.Place{place}, []*agentv1.Vpn{v}
	if err := s.Adopt(place.Id, func(policy.OrgVPN) (string, error) { return "", errors.New("refusée") }); err == nil || place.Policy != "" || v.Policy != "" {
		t.Fatalf("marked though refused: %v", err)
	}
	var given policy.OrgVPN
	if err := s.Adopt(place.Id, func(o policy.OrgVPN) (string, error) { given = o; return "bureau", nil }); err != nil {
		t.Fatal(err)
	}
	if given.Type != policy.VPNWireGuard || given.Auth != policy.AuthComputer || given.Endpoint != v.Endpoint || given.ServerKey != v.PeerKey ||
		len(given.AllowedIPs) != 1 || given.Keepalive != 25 || given.Name != "Bureau" {
		t.Fatalf("given: %+v", given)
	}
	s.Given = func() []Given {
		return []Given{{Key: "bureau", Name: given.Name, Endpoint: given.Endpoint, ServerKey: given.ServerKey, AllowedIPs: given.AllowedIPs, DNS: given.DNS, Keepalive: uint32(given.Keepalive)}}
	}
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	if len(s.state.Places) != 1 || len(s.state.Vpns) != 1 {
		t.Fatalf("another network: %v", s.state)
	}
	p, w := s.state.Places[0], s.state.Vpns[0]
	if p.Id != place.Id || p.Policy != "bureau" || p.PolicyPending || len(p.Uses) != 1 || w.PrivateKey != "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=" || len(w.Addresses) != 1 {
		t.Fatalf("not kept: %v %v", p, w)
	}
	if err := s.Adopt(place.Id, func(policy.OrgVPN) (string, error) { return "x", nil }); err != errAdoptOrg {
		t.Fatalf("adopted twice: %v", err)
	}
	other := &agentv1.Place{Id: "cccccccccccc", Name: "Maison", AllowedIps: []string{"192.168.1.0/24"}}
	s.state.Places = append(s.state.Places, other)
	if err := s.Adopt(other.Id, nil); err != errAdoptRemote {
		t.Fatalf("without connection: %v", err)
	}
	s.state.Vpns = append(s.state.Vpns, &agentv1.Vpn{Id: "dddddddddddd", Place: other.Id, PresharedKey: "x"})
	if err := s.Adopt(other.Id, nil); err != errAdoptShared {
		t.Fatalf("shared key: %v", err)
	}
	s.state.Vpns = append(s.state.Vpns, &agentv1.Vpn{Id: "eeeeeeeeeeee", Place: other.Id})
	if err := s.Adopt(other.Id, nil); err != errAdoptSeveral {
		t.Fatalf("several connections: %v", err)
	}
}

// IKEv2 by account: by person in the policy, her account kept.
func TestAdoptIKEv2(t *testing.T) {
	s := testService(t, AllRights)
	place := &agentv1.Place{Id: "aaaaaaaaaaaa", Name: "Siège", AllowedIps: []string{"10.0.0.0/8"}}
	v := &agentv1.Vpn{Id: "bbbbbbbbbbbb", Place: place.Id, Endpoint: "vpn.atelier.example:4500", Ikev2: &agentv1.Ikev2{ServerId: "vpn.atelier.example", Ca: "ca", Identity: "anne", Password: "secret",
		Algorithms: &agentv1.IkeAlgorithms{Ike: []string{"aes256gcm16-prfsha256-ecp256"}, Esp: []string{"aes256gcm16"}}}}
	s.state.Places, s.state.Vpns = []*agentv1.Place{place}, []*agentv1.Vpn{v}
	var given policy.OrgVPN
	if err := s.Adopt(place.Id, func(o policy.OrgVPN) (string, error) { given = o; return "siege", nil }); err != nil {
		t.Fatal(err)
	}
	if given.Type != policy.VPNIKEv2 || given.Auth != policy.AuthPerson || given.ServerID != "vpn.atelier.example" || given.ServerKey != "" || given.Algorithms == nil || given.Algorithms.ESP[0] != "aes256gcm16" {
		t.Fatalf("given: %+v", given)
	}
	s.Given = func() []Given {
		return []Given{{Key: "siege", Name: given.Name, Endpoint: given.Endpoint, AllowedIPs: given.AllowedIPs, IKEv2: &GivenIKEv2{ServerID: given.ServerID, CA: given.CA}}}
	}
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	if w := s.state.Vpns[0]; w.Ikev2.Identity != "anne" || w.Ikev2.Password != "secret" || s.state.Places[0].PolicyPending {
		t.Fatalf("account not kept: %v", w)
	}
}

// Given back to this computer, a private network of the policy keeps its
// key, its addresses and its uses, and a reconciliation without it in the
// policy keeps it as this computer's; a write refused marks it again.
func TestRelease(t *testing.T) {
	s := testService(t, AllRights)
	place := &agentv1.Place{Id: "aaaaaaaaaaaa", Name: "Bureau", AllowedIps: []string{"10.0.0.0/8"}, Uses: []*agentv1.Use{{Environment: "travail", On: true}}}
	v := &agentv1.Vpn{Id: "bbbbbbbbbbbb", Place: place.Id, Name: "Bureau", Endpoint: "vpn.atelier.example:51820", PeerKey: "EQNsbBSUzaJ9VWLX74cjzW66F1ql6K/mzlrkdk/iI/E=",
		PrivateKey: "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", Addresses: []string{"10.8.0.12/32"}}
	s.state.Places, s.state.Vpns = []*agentv1.Place{place}, []*agentv1.Vpn{v}
	if err := s.Release(place.Id, func(string) error { return nil }); err != errReleaseOwn {
		t.Fatalf("one of this computer given back: %v", err)
	}
	if err := s.Adopt(place.Id, func(policy.OrgVPN) (string, error) { return "bureau", nil }); err != nil {
		t.Fatal(err)
	}
	if got := s.GivenKey(place.Id); got != "bureau" {
		t.Fatalf("key %q", got)
	}
	if err := s.Release(place.Id, func(string) error { return errors.New("refusée") }); err == nil || s.GivenKey(place.Id) != "bureau" {
		t.Fatalf("unmarked though refused: %v", err)
	}
	removed := ""
	if err := s.Release(place.Id, func(key string) error { removed = key; return nil }); err != nil || removed != "bureau" {
		t.Fatalf("given back: %v, removed %q", err, removed)
	}
	s.Given = func() []Given { return nil }
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	if len(s.state.Places) != 1 || len(s.state.Vpns) != 1 {
		t.Fatalf("forgotten: %v", s.state)
	}
	p, w := s.state.Places[0], s.state.Vpns[0]
	if p.Policy != "" || w.Policy != "" || len(p.Uses) != 1 || w.PrivateKey != "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=" || len(w.Addresses) != 1 {
		t.Fatalf("not kept: %v %v", p, w)
	}
}
