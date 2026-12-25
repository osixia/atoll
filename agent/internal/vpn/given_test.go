package vpn

import (
	"bytes"
	"context"
	"testing"

	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestGivenNetworkFollowsTheOpenPerson(t *testing.T) {
	s := testService(t, AllRights)
	ctx := t.Context()
	alice, bob := dirFiles{t.TempDir()}, dirFiles{t.TempDir()}
	calls := 0
	s.Given = func() []Given {
		calls++
		return []Given{{Key: "bureau", Name: "Bureau", Endpoint: "vpn.atelier.example:51820",
			ServerKey: testKey(1), AllowedIPs: []string{"10.0.0.0/8"}}}
	}
	if err := s.Reload(ctx, personaldir.Closed{}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	if calls != 0 || len(s.state.Vpns) != 0 || len(s.state.Places) != 0 {
		t.Fatal("policy reconciled before opening a personal space")
	}

	open := func(files dirFiles) *agentv1.Vpn {
		t.Helper()
		if err := s.Reload(ctx, files); err != nil {
			t.Fatal(err)
		}
		if len(s.state.Vpns) != 1 || s.state.Vpns[0].PrivateKey == "" {
			t.Fatal("missing personal WireGuard key")
		}
		return s.state.Vpns[0]
	}
	key := open(alice).PrivateKey
	const address = "10.8.0.12/32"
	if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN,
		Id: "bureau", VpnAddresses: []string{address}}); r.Error != "" {
		t.Fatal(r.Error)
	}
	before, err := alice.Read(personalFile, 0)
	if err != nil {
		t.Fatal(err)
	}

	if v := open(bob); v.PrivateKey == key || len(v.Addresses) != 0 {
		t.Fatal("Bob inherited Alice's WireGuard key or enrolment")
	}
	after, err := alice.Read(personalFile, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("opening Bob's space changed Alice's stored networks")
	}
	if v := open(alice); v.PrivateKey != key || len(v.Addresses) != 1 || v.Addresses[0] != address {
		t.Fatal("Alice's WireGuard key or enrolment lost on reopening")
	}
}

// A private network of the organisation is taken up with a key made here,
// waits for its address, its tunnel down, is neither changed nor deleted
// by the interface, and goes with the policy.
func TestPrivateNetworkOfTheOrganisation(t *testing.T) {
	s := testService(t, AllRights)
	given := []Given{{Key: "bureau", Name: "Bureau", Endpoint: "vpn.atelier.example:51820", ServerKey: "EQNsbBSUzaJ9VWLX74cjzW66F1ql6K/mzlrkdk/iI/E=", AllowedIPs: []string{"10.0.0.0/8"}, DNS: []string{"10.0.0.1"}}}
	s.Given = func() []Given { return given }
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	if len(s.state.Places) != 1 || len(s.state.Vpns) != 1 {
		t.Fatalf("state %v", s.state)
	}
	p, v := s.state.Places[0], s.state.Vpns[0]
	if p.Policy != "bureau" || v.Policy != "bureau" || !p.PolicyPending || p.PolicyPublicKey == "" || p.PolicyPublicKey != v.PublicKey || v.PrivateKey == "" {
		t.Fatalf("taken up %v %v", p, v)
	}
	key := v.PrivateKey
	if e, err := effective(s.state, nil, func(string) bool { return true }); err != nil || len(e) != 1 || !resting(e[0]) {
		t.Fatalf("a connection without its address not kept down: %v %v", e, err)
	}
	ctx := context.Background()
	for _, r := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_DELETE, Id: v.Id},
		{Action: agentv1.Action_ACTION_DELETE_PLACE, Id: p.Id},
		{Action: agentv1.Action_ACTION_SAVE, Vpn: &agentv1.Vpn{Id: v.Id, Name: "Autre"}},
		{Action: agentv1.Action_ACTION_SAVE_PLACE, Place: &agentv1.Place{Id: p.Id, Name: "Autre", AllowedIps: []string{"10.0.0.0/8"}}},
	} {
		if s.Call(ctx, r).Error == "" {
			t.Fatalf("%v accepted on the network of the organisation", r.Action)
		}
	}
	if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: "bureau", VpnAddresses: []string{"10.8.0.12/32"}}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if e, err := effective(s.state, nil, func(string) bool { return true }); err != nil || len(e) != 1 || s.state.Places[0].PolicyPending {
		t.Fatalf("with its address: %v %v", e, err)
	}
	given[0].Endpoint = "vpn2.atelier.example:51820"
	if err := s.ReconcileGiven(); err != nil || s.state.Vpns[0].Endpoint != "vpn2.atelier.example:51820" || s.state.Vpns[0].PrivateKey != key || len(s.state.Vpns[0].Addresses) != 1 {
		t.Fatalf("followed the policy, key and address kept: %v %v", s.state.Vpns, err)
	}
	given = nil
	if err := s.ReconcileGiven(); err != nil || len(s.state.Vpns) != 0 || len(s.state.Places) != 0 {
		t.Fatalf("still there without the policy: %v", err)
	}
}

// testCA is an authority made for the tests.
const testCA = `-----BEGIN CERTIFICATE-----
MIIBgzCCASmgAwIBAgIUS3innLiSKXwMtcK2Sk6vTsLbls0wCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLZXhhbXBsZS5vcmcwIBcNMjYxMjI1MDgwMjQzWhgPMjEyNjEy
MDEwODAyNDNaMBYxFDASBgNVBAMMC2V4YW1wbGUub3JnMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEVjT/TYCD88JbsylXk1b6deRHsSOqV3PdeqjrADIOBVGkOMHZ
BB0AHMjSpS5UvYRdGIbYTAXlw1Y1oli4wiuY3qNTMFEwHQYDVR0OBBYEFF8XrTP0
slvomJ5EagVhQQmquDYkMB8GA1UdIwQYMBaAFF8XrTP0slvomJ5EagVhQQmquDYk
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgCLWwoPdCZiJHDHtY
qOO5eK2Ef/+I2iW58KlMiq7nJsgCIQDB5nx8hJlXzP5kDPYfr9Ogq+hOASVzxnVh
6RWC36I83A==
-----END CERTIFICATE-----
`

// A private network of IKEv2 by person: no key, it waits for her account,
// which she gives with the right to connect, never read back; the server
// gives the address; a policy that turns it into WireGuard forgets it. Her
// own connections of IKEv2 are in ikev2_test.go.
func TestIKEv2NetworkOfThePerson(t *testing.T) {
	s := testService(t, AllRights)
	given := []Given{{Key: "siege", Name: "Siège", Endpoint: "vpn.atelier.example:500", AllowedIPs: []string{"10.0.0.0/8"},
		IKEv2: &GivenIKEv2{ServerID: "vpn.atelier.example", CA: testCA}}}
	s.Given = func() []Given { return given }
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	p, v := s.state.Places[0], s.state.Vpns[0]
	if !p.PolicyLogin || !p.PolicyPending || p.PolicyPublicKey != "" || v.PrivateKey != "" || v.Ikev2.GetServerId() != "vpn.atelier.example" {
		t.Fatalf("taken up %v %v", p, v)
	}
	if e, err := effective(s.state, nil, func(string) bool { return true }); err != nil || len(e) != 1 || !resting(e[0]) {
		t.Fatalf("a connection without the account not kept down: %v %v", e, err)
	}
	ctx := context.Background()
	for _, r := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: "siege", VpnAddresses: []string{"10.8.0.12/32"}},
		{Action: agentv1.Action_ACTION_SET_ORG_VPN_LOGIN, Id: "siege", VpnIdentity: "marie }", VpnPassword: "secret"},
		{Action: agentv1.Action_ACTION_SET_ORG_VPN_LOGIN, Id: "siege", VpnIdentity: "marie", VpnPassword: ""},
		{Action: agentv1.Action_ACTION_SET_ORG_VPN_LOGIN, Id: "autre", VpnIdentity: "marie", VpnPassword: "secret"},
	} {
		if s.Call(ctx, r).Error == "" {
			t.Fatalf("%v accepted", r)
		}
	}
	s.Rights = func() Permissions { return Permissions{Manage: true, Assign: true} }
	if s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORG_VPN_LOGIN, Id: "siege", VpnIdentity: "marie", VpnPassword: "secret"}).Error == "" {
		t.Fatal("an account given without the right to connect")
	}
	s.Rights = func() Permissions { return AllRights }
	r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORG_VPN_LOGIN, Id: "siege", VpnIdentity: "marie@atelier.example", VpnPassword: "pa\"ss}"})
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	if r.Vpns[0].Ikev2.GetPassword() != "" || r.Vpns[0].Ikev2.GetIdentity() != "marie@atelier.example" || r.Places[0].PolicyPending || r.Places[0].PolicyIdentity != "marie@atelier.example" {
		t.Fatalf("response %v %v", r.Vpns[0], r.Places[0])
	}
	e, err := effective(s.state, nil, func(string) bool { return true })
	if err != nil || len(e) != 1 || e[0].Ikev2.GetPassword() != "pa\"ss}" {
		t.Fatalf("with the account: %v %v", e, err)
	}
	// Followed, the account kept; saved by the interface, refused.
	given[0].Endpoint = "vpn2.atelier.example:500"
	if err := s.ReconcileGiven(); err != nil || s.state.Vpns[0].Ikev2.GetPassword() != "pa\"ss}" {
		t.Fatalf("account lost: %v", err)
	}
	if s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: &agentv1.Vpn{Id: s.state.Vpns[0].Id, Name: "Autre"}}).Error == "" {
		t.Fatal("changed by the interface")
	}
	// Forgotten, it waits again.
	if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORG_VPN_LOGIN, Id: "siege"}); r.Error != "" || !r.Places[0].PolicyPending {
		t.Fatalf("forgotten: %v", r.Error)
	}
	// Turned into WireGuard: the account goes, a key is made.
	given[0].IKEv2, given[0].ServerKey = nil, "EQNsbBSUzaJ9VWLX74cjzW66F1ql6K/mzlrkdk/iI/E="
	if err := s.ReconcileGiven(); err != nil || s.state.Vpns[0].Ikev2 != nil || s.state.Vpns[0].PrivateKey == "" || s.state.Places[0].PolicyLogin {
		t.Fatalf("WireGuard: %v %v", s.state.Vpns[0], err)
	}
}
