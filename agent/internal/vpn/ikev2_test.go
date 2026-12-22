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
	"strings"
	"testing"
	"time"

	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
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

// Two connections of IKEv2 to the same server: the second fails alone, the
// VM keeping the first.
func TestOneIKEv2ConnectionPerServer(t *testing.T) {
	vm := &fakeVM{handshakes: map[string]int64{}}
	l := &Linux{Environments: []string{"debian"}, VM: vm, Firewall: &fakeFirewall{},
		Run: func(context.Context, string, string, ...string) (string, error) { return "", nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}}
	ike := func(id, endpoint string) *agentv1.Vpn {
		return &agentv1.Vpn{Id: id, Name: id, Endpoint: endpoint, AllowedIps: []string{"10.0.0.0/8"},
			Ikev2: &agentv1.Ikev2{ServerId: "s", Ca: testCA, Identity: "marie", Password: "secret"},
			Uses:  []*agentv1.Use{{Environment: "debian", Required: true}}}
	}
	first, second := ike("010203040506", "a.example:500"), ike("010203040507", "b.example:500")
	if err := l.Apply(context.Background(), []*agentv1.Vpn{first, second}); err != nil {
		t.Fatal(err)
	}
	if len(vm.config.GetTunnels()) != 1 || vm.config.Tunnels[0].Id != first.Id || vm.config.Tunnels[0].Kind != vpnvmv1.TunnelKind_TUNNEL_KIND_IKEV2 {
		t.Fatalf("tunnels %v", vm.config.GetTunnels())
	}
	if second.Link != "failed" || !strings.Contains(second.Failure, "déjà ce serveur") || first.Link == "failed" {
		t.Fatalf("first %s, second %s %q", first.Link, second.Link, second.Failure)
	}
}
