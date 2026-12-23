package vpn

import (
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/transferstate"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/ikealgo"
	"google.golang.org/protobuf/proto"
)

// The profile saved for this person must reopen unchanged, and only the
// access chosen for export may retain its credentials on the new computer.
func TestTransferPrivateNetworks(t *testing.T) {
	ca, err := CanonicalCA(realCA(t))
	if err != nil {
		t.Fatal(err)
	}
	s := testService(t, AllRights)
	s.Given = func() []Given {
		return []Given{
			{Key: "bureau", Name: "Bureau", Endpoint: "vpn.example.org:51820", ServerKey: testVPN().PeerKey, AllowedIPs: []string{"10.0.0.0/8"}},
			{Key: "atelier", Name: "Atelier", Endpoint: "atelier.example.org:500", IKEv2: &GivenIKEv2{ServerID: "atelier.example.org", CA: ca, Computer: true}, AllowedIPs: []string{"172.16.0.0/16"}},
			{Key: "equipe", Name: "Équipe", Endpoint: "equipe.example.org:500", IKEv2: &GivenIKEv2{ServerID: "equipe.example.org", CA: ca, Algorithms: &ikealgo.Algorithms{IKE: []string{"aes256gcm16-prfsha256-ecp256"}, ESP: []string{"aes256gcm16"}}}, AllowedIPs: []string{"192.168.0.0/16"}},
		}
	}
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	reopen := func() {
		t.Helper()
		reopened, err := Open(s.path, s.environments, &fakeDriver{})
		if err != nil || !proto.Equal(reopened.state, s.state) {
			t.Fatalf("private networks changed after reopening: %v", err)
		}
	}
	reopen()
	for _, r := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: "bureau", VpnAddresses: []string{"10.8.0.12/32"}},
		{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: "atelier", VpnCertificate: sign(t, s.state.Places[1].PolicyCertificateRequest, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))},
		{Action: agentv1.Action_ACTION_SET_ORG_VPN_LOGIN, Id: "equipe", VpnIdentity: "compte", VpnPassword: "example"},
	} {
		if msg := s.Call(t.Context(), r).Error; msg != "" {
			t.Fatal(msg)
		}
	}
	reopen()
	_, person := splitState(s.state)
	raw, err := proto.Marshal(person)
	if err != nil {
		t.Fatal(err)
	}
	input := transferstate.State{personalFile: raw}
	for _, v := range append([]*agentv1.Vpn{nil}, person.Vpns...) {
		var selected []string
		if v != nil {
			selected = []string{"vpn:" + v.Id}
		}
		state, err := input.Filter(true, selected)
		if err != nil {
			t.Fatal(err)
		}
		state, _, err = state.Remap(map[string]string{})
		if err != nil {
			t.Fatal(err)
		}
		state, err = state.ReidentifyNetworks("person")
		if err != nil {
			t.Fatal(err)
		}
		var received agentv1.StoredState
		if err := proto.Unmarshal(state[personalFile], &received); err != nil {
			t.Fatal(err)
		}
		if err := ValidatePortable(&received, []string{HostEnvironment}); err != nil {
			t.Fatal(err)
		}
		if len(received.Vpns) != len(selected) {
			t.Fatal("unexpected access in export")
		}
		// The destination loads the imported files, then reapplies its policy.
		dest := testService(t, AllRights)
		dest.Given = s.Given
		if err := dest.personal.Write(personalFile, state[personalFile]); err != nil {
			t.Fatal(err)
		}
		if err := dest.Reload(t.Context(), dest.personal); err != nil {
			t.Fatal(err)
		}
		if len(dest.state.Vpns) != len(person.Vpns) {
			t.Fatal("missing policy networks after import")
		}
		for _, got := range dest.state.Vpns {
			if v == nil || got.Policy != v.Policy {
				if !pending(got) {
					t.Fatalf("unselected access ready for %s", got.Policy)
				}
				continue
			}
			if pending(got) || got.PrivateKey != v.PrivateKey || !proto.Equal(got.Ikev2, v.Ikev2) {
				t.Fatalf("selected access changed after import for %s", got.Policy)
			}
		}
		if v != nil {
			got := received.Vpns[0]
			if got.Policy != v.Policy || got.PrivateKey != v.PrivateKey || !proto.Equal(got.Ikev2, v.Ikev2) {
				t.Fatalf("credentials not preserved for %s", v.Policy)
			}
		}
	}
	for _, change := range []func(*agentv1.Vpn){
		func(v *agentv1.Vpn) { v.PrivateKey = testVPN().PrivateKey },
		func(v *agentv1.Vpn) { v.Ikev2.PrivateKey += "extra" },
		func(v *agentv1.Vpn) { v.Ikev2.Certificate = ca },
		func(v *agentv1.Vpn) { v.Ikev2.Ca = "invalid" },
	} {
		bad := proto.Clone(person).(*agentv1.StoredState)
		change(bad.Vpns[1])
		if ValidatePortable(bad, nil) == nil {
			t.Fatal("invalid credentials accepted")
		}
	}
}
