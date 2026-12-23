package vpn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/ikealgo"
)

// realCA is a certificate of an authority, in DER.
func realCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Autorité"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// A certificate, PEM or DER, is written again as PEM alone; anything else
// is refused.
func TestCanonicalCA(t *testing.T) {
	der := realCA(t)
	want := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	for name, data := range map[string][]byte{"der": der, "pem": []byte(want), "pem with headers": []byte("# notre autorité\n" + want)} {
		if got, err := CanonicalCA(data); err != nil || got != want {
			t.Fatalf("%s: %q %v", name, got, err)
		}
	}
	for name, data := range map[string][]byte{
		"empty":      nil,
		"text":       []byte("[Interface]\n"),
		"two":        []byte(want + want),
		"key":        pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"not a cert": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}),
		"after":      []byte(want + "secret\n"),
		"too large":  []byte(strings.Repeat("a", MaxCA+1)),
	} {
		if _, err := CanonicalCA(data); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// The person makes her own IKEv2 connection: the port and the identity of
// the server by default, the certificate and the password kept when left
// empty, the password never read back.
func TestIKEv2ConnectionOfThePerson(t *testing.T) {
	s := testService(t, AllRights)
	ctx := context.Background()
	ca := string(realCA(t))
	in := &agentv1.Vpn{Name: "Atelier", Endpoint: "vpn.atelier.example", AllowedIps: []string{"10.0.0.0/8"},
		Ikev2: &agentv1.Ikev2{Identity: "marie", Password: "secret", Ca: ca}}
	r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: in, NewPlace: "Atelier"})
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	v := s.state.Vpns[0]
	if v.Endpoint != "vpn.atelier.example:500" || v.Ikev2.ServerId != "vpn.atelier.example" || !strings.HasPrefix(v.Ikev2.Ca, "-----BEGIN CERTIFICATE-----\n") || v.PrivateKey != "" {
		t.Fatalf("saved %v", v)
	}
	if r.Vpns[0].Ikev2.GetPassword() != "" {
		t.Fatal("password read back")
	}
	if e, err := effective(s.state, nil, func(string) bool { return true }); err != nil || len(e) != 1 {
		t.Fatalf("not in the tunnels: %v %v", e, err)
	}
	reopened, err := Open(s.path, s.environments, &fakeDriver{})
	if err != nil || len(reopened.state.Vpns) != 1 || reopened.state.Vpns[0].Ikev2.GetPassword() != in.Ikev2.Password {
		t.Fatalf("personal IKEv2 account lost after reopening: %v", err)
	}
	// Changed without certificate nor password: both kept.
	r = s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: &agentv1.Vpn{Id: v.Id, Name: "Atelier", Place: v.Place, Endpoint: "vpn2.atelier.example:4500",
		Ikev2: &agentv1.Ikev2{Identity: "marie2", ServerId: "serveur.atelier.example"}}, Place: &agentv1.Place{Id: v.Place, Name: "Atelier", AllowedIps: []string{"10.0.0.0/8"}}})
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	if v := s.state.Vpns[0]; v.Ikev2.Password != "secret" || v.Ikev2.Ca == "" || v.Ikev2.Identity != "marie2" || v.Endpoint != "vpn2.atelier.example:4500" || v.Ikev2.ServerId != "serveur.atelier.example" {
		t.Fatalf("changed %v", v)
	}
	for name, bad := range map[string]*agentv1.Ikev2{
		"no certificate": {Identity: "marie", Password: "secret"},
		"bad identity":   {Identity: "marie }", Password: "secret", Ca: ca},
		"no password":    {Identity: "marie", Ca: ca},
		"bad cert":       {Identity: "marie", Password: "secret", Ca: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"},
	} {
		if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: &agentv1.Vpn{Name: "Autre", Endpoint: "b.example", AllowedIps: []string{"10.1.0.0/16"}, Ikev2: bad}, NewPlace: "Autre"}); r.Error == "" {
			t.Fatalf("%s accepted", name)
		}
	}
	if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: in, ImportConfig: "[Interface]\n"}); r.Error == "" {
		t.Fatal("a file of WireGuard and an account of IPsec at once")
	}
	if len(s.state.Vpns) != 1 {
		t.Fatalf("connections %d", len(s.state.Vpns))
	}
}

// The person gives algorithms to her own connection, each refusal under its
// value; none given back leaves those of strongSwan. Those of a network of
// the policy are the policy's: followed, and never changed by her.
func TestIKEv2Algorithms(t *testing.T) {
	s := testService(t, AllRights)
	ca, err := CanonicalCA(realCA(t))
	if err != nil {
		t.Fatal(err)
	}
	save := func(a *agentv1.IkeAlgorithms) *agentv1.Response {
		in := &agentv1.Vpn{Name: "Atelier", Endpoint: "vpn.atelier.example", AllowedIps: []string{"10.0.0.0/8"}, Ikev2: &agentv1.Ikev2{Identity: "marie", Password: "secret", Ca: ca, Algorithms: a}}
		r := &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: in, NewPlace: "Atelier"}
		if len(s.state.Vpns) > 0 {
			in.Id, in.Place, r.NewPlace = s.state.Vpns[0].Id, s.state.Vpns[0].Place, ""
			r.Place = &agentv1.Place{Id: in.Place, Name: "Atelier", AllowedIps: in.AllowedIps}
		}
		return s.Call(t.Context(), r)
	}
	ike, esp := []string{"aes256gcm16-prfsha256-ecp256"}, []string{"aes256gcm16"}
	for _, c := range []struct {
		a     *agentv1.IkeAlgorithms
		field agentv1.ErrorField
	}{
		{&agentv1.IkeAlgorithms{Ike: []string{"aes256-sha1-modp1024"}, Esp: esp}, agentv1.ErrorField_ERROR_FIELD_IKE_ALGORITHMS},
		{&agentv1.IkeAlgorithms{Ike: ike, Esp: []string{"aes256gcm16\n}"}}, agentv1.ErrorField_ERROR_FIELD_ESP_ALGORITHMS},
		{&agentv1.IkeAlgorithms{Ike: ike}, agentv1.ErrorField_ERROR_FIELD_ESP_ALGORITHMS},
		{&agentv1.IkeAlgorithms{Esp: esp}, agentv1.ErrorField_ERROR_FIELD_IKE_ALGORITHMS},
		{&agentv1.IkeAlgorithms{Signatures: []string{"any"}}, agentv1.ErrorField_ERROR_FIELD_SIGNATURES},
	} {
		if r := save(c.a); r.Error == "" || r.ErrorField != c.field {
			t.Fatalf("%v: %q under %v", c.a, r.Error, r.ErrorField)
		}
	}
	r := save(&agentv1.IkeAlgorithms{Ike: ike, Esp: esp, Signatures: []string{"ecdsa-256-sha256"}})
	if r.Error != "" || !slices.Equal(r.Vpns[0].Ikev2.GetAlgorithms().GetIke(), ike) {
		t.Fatalf("saved %q %v", r.Error, r.Vpns)
	}
	reopened, err := Open(s.path, s.environments, &fakeDriver{})
	if err != nil || !slices.Equal(reopened.state.Vpns[0].Ikev2.GetAlgorithms().GetEsp(), esp) {
		t.Fatalf("lost after reopening: %v", err)
	}
	if r := save(&agentv1.IkeAlgorithms{}); r.Error != "" || s.state.Vpns[0].Ikev2.Algorithms != nil {
		t.Fatalf("not given back to strongSwan: %q %v", r.Error, s.state.Vpns[0].Ikev2.Algorithms)
	}

	s = testService(t, AllRights)
	given := []Given{{Key: "siege", Name: "Siège", Endpoint: "vpn.example.org:500", AllowedIPs: []string{"10.0.0.0/8"},
		IKEv2: &GivenIKEv2{ServerID: "vpn.example.org", CA: ca, Algorithms: &ikealgo.Algorithms{IKE: ike, ESP: esp}}}}
	s.Given = func() []Given { return given }
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	if r := s.Call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_ORG_VPN_LOGIN, Id: "siege", VpnIdentity: "marie", VpnPassword: "secret"}); r.Error != "" || !slices.Equal(r.Vpns[0].Ikev2.GetAlgorithms().GetIke(), ike) {
		t.Fatalf("not shown to the person: %q %v", r.Error, r.Vpns)
	}
	if r := save(nil); r.Error == "" || len(s.state.Vpns[0].Ikev2.GetAlgorithms().GetIke()) != 1 {
		t.Fatal("the algorithms of the policy changed by the person")
	}
	given[0].IKEv2 = &GivenIKEv2{ServerID: "vpn.example.org", CA: ca, Algorithms: &ikealgo.Algorithms{IKE: []string{"aes256-sha512-ecp521"}, ESP: esp}}
	if err := s.ReconcileGiven(); err != nil || s.state.Vpns[0].Ikev2.Algorithms.Ike[0] != "aes256-sha512-ecp521" || s.state.Vpns[0].Ikev2.Password != "secret" {
		t.Fatalf("policy not followed: %v %v", err, s.state.Vpns[0])
	}
	given[0].IKEv2 = &GivenIKEv2{ServerID: "vpn.example.org", CA: ca}
	if err := s.ReconcileGiven(); err != nil || s.state.Vpns[0].Ikev2.Algorithms != nil {
		t.Fatalf("removed from the policy, kept: %v", err)
	}
}

// Several connections of IKEv2 to one server: each goes out from its own
// address, kept when another goes, and the firewall opens to each its server
// alone; the address freed serves another connection only once every plan
// naming it is closed (ARCHITECTURE.md 11.6.3).
func TestSeveralIKEv2ConnectionsPerServer(t *testing.T) {
	vm, fw := &fakeVM{handshakes: map[string]int64{}}, &fakeFirewall{}
	l := &Linux{Environments: []string{"debian", "ubuntu"}, VM: vm, Firewall: fw,
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	ike := func(id, environment, endpoint string) *agentv1.Vpn {
		return &agentv1.Vpn{Id: id, Name: id, Endpoint: endpoint, AllowedIps: []string{"10.0.0.0/8"},
			Ikev2: &agentv1.Ikev2{ServerId: "s", Ca: testCA, Identity: "marie", Password: "secret"},
			Uses:  []*agentv1.Use{{Environment: environment, Required: true}}}
	}
	apply := func(vpns ...*agentv1.Vpn) map[string]string {
		t.Helper()
		if err := l.Apply(context.Background(), vpns); err != nil {
			t.Fatal(err)
		}
		if err := vpnvm.Validate(vm.config); err != nil {
			t.Fatal(err)
		}
		if err := fwvm.Validate(fw.plans[len(fw.plans)-1]); err != nil {
			t.Fatal(err)
		}
		locals := map[string]string{}
		for _, tunnel := range vm.config.Tunnels {
			locals[tunnel.Id] = tunnel.LocalAddress
		}
		return locals
	}
	first, second := ike("010203040506", "debian", "a.example:500"), ike("010203040507", "ubuntu", "b.example:500")
	locals := apply(first, second)
	if len(locals) != 2 || locals[first.Id] == "" || locals[second.Id] == "" || locals[first.Id] == locals[second.Id] || first.Link == "failed" || second.Link == "failed" {
		t.Fatalf("local addresses %v, first %s, second %s", locals, first.Link, second.Link)
	}
	want := []string{locals[first.Id] + " 198.51.100.7:500", locals[first.Id] + " 198.51.100.7:4500", locals[second.Id] + " 198.51.100.7:500", locals[second.Id] + " 198.51.100.7:4500"}
	if got := serversOf(fw.plans[len(fw.plans)-1]); !slices.Equal(got, want) {
		t.Fatalf("servers %v, want %v", got, want)
	}
	// One up, the other not: each its own state.
	vm.handshakes[second.Id] = time.Now().Unix()
	if err := l.Refresh(context.Background(), []*agentv1.Vpn{first, second}); err != nil {
		t.Fatal(err)
	}
	if first.Link == "on" || second.Link != "on" {
		t.Fatalf("first %s, second %s", first.Link, second.Link)
	}
	// The first goes: the second keeps its address, and what frees the other
	// closes every plan first.
	before := len(fw.plans)
	if got := apply(second); got[second.Id] != locals[second.Id] || !fw.plans[before].Closed {
		t.Fatalf("second from %v, was %v; plan %v", got, locals, fw.plans[before])
	}
	third := ike("010203040508", "debian", "a.example:500")
	if got := apply(second, third); got[second.Id] != locals[second.Id] || got[third.Id] != locals[first.Id] {
		t.Fatalf("addresses %v after %v", got, locals)
	}
}
