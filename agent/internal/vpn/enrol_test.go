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
	"strings"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// sign is what the administrator does: a certificate of the authority for
// the key of request, valid from notBefore to notAfter.
func sign(t *testing.T, request string, notBefore, notAfter time.Time) string {
	t.Helper()
	block, _ := pem.Decode([]byte(request))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("request %v", err)
	}
	ca, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: csr.Subject, NotBefore: notBefore, NotAfter: notAfter}
	issuer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Autorité"}}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, csr.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// IKEv2 by this computer: a key made here, its request to give, the
// certificate the organisation gives back, checked against the key; the
// key never read back; kept while the policy keeps the way.
func TestEnrolByComputer(t *testing.T) {
	s := testService(t, AllRights)
	given := []Given{{Key: "usine", Name: "Usine", Endpoint: "vpn.atelier.example:500", AllowedIPs: []string{"10.0.0.0/8"},
		IKEv2: &GivenIKEv2{ServerID: "vpn.atelier.example", CA: testCA, Computer: true}}}
	s.Given = func() []Given { return given }
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	p, v := s.state.Places[0], s.state.Vpns[0]
	if p.PolicyLogin || !p.PolicyPending || !strings.HasPrefix(p.PolicyCertificateRequest, "-----BEGIN CERTIFICATE REQUEST-----") || !strings.HasPrefix(v.Ikev2.PrivateKey, "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("taken up %v %v", p, v)
	}
	key, request := v.Ikev2.PrivateKey, p.PolicyCertificateRequest
	ctx := context.Background()
	r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if r.Vpns[0].Ikev2.PrivateKey != "" || r.Places[0].PolicyCertificateRequest != request {
		t.Fatal("the key read back, or the request not given")
	}
	name, data, err := s.OrgRequest("usine")
	if err != nil || name != "osixia-atoll-usine.csr" || string(data) != request {
		t.Fatalf("request %s %v", name, err)
	}
	block, _ := pem.Decode(data)
	csr, _ := x509.ParseCertificateRequest(block.Bytes)
	private, _ := computerKey(key)
	if !csr.PublicKey.(*ecdsa.PublicKey).Equal(&private.PublicKey) || csr.Subject.CommonName != ComputerName(&private.PublicKey) {
		t.Fatal("the request is not of the key of this computer")
	}
	now := time.Now()
	_, otherRequest, _ := newComputerKey()
	for name, cert := range map[string]string{
		"other key": sign(t, otherRequest, now.Add(-time.Hour), now.Add(time.Hour)),
		"expired":   sign(t, request, now.Add(-2*time.Hour), now.Add(-time.Hour)),
		"to come":   sign(t, request, now.Add(48*time.Hour), now.Add(72*time.Hour)),
		"not one":   "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
	} {
		if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: "usine", VpnCertificate: cert}); r.Error == "" {
			t.Fatalf("%s accepted", name)
		}
	}
	for name, r := range map[string]*agentv1.Request{
		"addresses": {Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: "usine", VpnAddresses: []string{"10.8.0.12/32"}},
		"account":   {Action: agentv1.Action_ACTION_SET_ORG_VPN_LOGIN, Id: "usine", VpnIdentity: "marie", VpnPassword: "secret"},
	} {
		if s.Call(ctx, r).Error == "" {
			t.Fatalf("%s accepted", name)
		}
	}
	if e, err := effective(s.state, nil, func(string) bool { return true }); err != nil || len(e) != 1 || !resting(e[0]) {
		t.Fatalf("not kept down before its certificate: %v %v", e, err)
	}
	until := now.Add(365 * 24 * time.Hour).Truncate(time.Second)
	cert := sign(t, request, now.Add(-time.Minute), until)
	r = s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: "usine", VpnCertificate: "\n" + cert})
	if r.Error != "" || r.Places[0].PolicyPending || r.Places[0].PolicyCertificateUntil != until.Unix() {
		t.Fatalf("enrolled: %v %v", r.Error, r.Places[0])
	}
	e, err := effective(s.state, nil, func(string) bool { return true })
	if err != nil || len(e) != 1 || e[0].Ikev2.Certificate != cert {
		t.Fatalf("with its certificate: %v %v", e, err)
	}
	// Followed, key and certificate kept; by person, both go.
	given[0].Endpoint = "vpn2.atelier.example:500"
	if err := s.ReconcileGiven(); err != nil || s.state.Vpns[0].Ikev2.PrivateKey != key || s.state.Vpns[0].Ikev2.Certificate != cert || s.state.Places[0].PolicyCertificateRequest != request {
		t.Fatalf("lost: %v", err)
	}
	given[0].IKEv2.Computer = false
	if err := s.ReconcileGiven(); err != nil || s.state.Vpns[0].Ikev2.PrivateKey != "" || s.state.Places[0].PolicyCertificateRequest != "" || !s.state.Places[0].PolicyLogin {
		t.Fatalf("by person: %v %v", s.state.Vpns[0], err)
	}
	given[0].IKEv2.Computer = true
	if err := s.ReconcileGiven(); err != nil || s.state.Vpns[0].Ikev2.PrivateKey == key || s.state.Vpns[0].Ikev2.Certificate != "" {
		t.Fatalf("by computer again, a new key: %v", err)
	}
	// Of the person, never by computer.
	mine := &agentv1.Vpn{Name: "Mien", Endpoint: "b.example", AllowedIps: []string{"10.1.0.0/16"},
		Ikev2: &agentv1.Ikev2{Computer: true, PrivateKey: key, Certificate: cert, Ca: string(realCA(t)), Identity: "marie", Password: "secret"}}
	if r := s.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SAVE, Vpn: mine, NewPlace: "Mien"}); r.Error != "" {
		t.Fatal(r.Error)
	}
	for _, v := range s.state.Vpns {
		if v.Policy == "" && (v.Ikev2.Computer || v.Ikev2.PrivateKey != "" || v.Ikev2.Certificate != "") {
			t.Fatalf("by computer from the interface: %v", v)
		}
	}
}

// The request of WireGuard: its public key, in a text for the
// administrator.
func TestOrgRequestOfWireGuard(t *testing.T) {
	s := testService(t, AllRights)
	s.Given = func() []Given {
		return []Given{{Key: "bureau", Name: "Bureau", Endpoint: "vpn.atelier.example:51820", ServerKey: "EQNsbBSUzaJ9VWLX74cjzW66F1ql6K/mzlrkdk/iI/E=", AllowedIPs: []string{"10.0.0.0/8"}}}
	}
	if err := s.ReconcileGiven(); err != nil {
		t.Fatal(err)
	}
	name, data, err := s.OrgRequest("bureau")
	if err != nil || name != "osixia-atoll-bureau-wireguard.txt" || !strings.Contains(string(data), s.state.Vpns[0].PublicKey) || strings.Contains(string(data), s.state.Vpns[0].PrivateKey) {
		t.Fatalf("%s %q %v", name, data, err)
	}
	if r := s.Call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_ENROL_ORG_VPN, Id: "bureau", VpnCertificate: "x"}); r.Error == "" {
		t.Fatal("a certificate for WireGuard")
	}
	if _, _, err := s.OrgRequest("autre"); err == nil {
		t.Fatal("an unknown network")
	}
}
