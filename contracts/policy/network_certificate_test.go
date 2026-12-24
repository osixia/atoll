package policy_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
)

func asPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestReadNetworkCertificate(t *testing.T) {
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := authoritytest.Client(t, now, &key.PublicKey, nil)
	for name, data := range map[string][]byte{"DER": good, "PEM": []byte(asPEM(good)),
		"any use":         authoritytest.Client(t, now, &key.PublicKey, func(c *x509.Certificate) { c.ExtKeyUsage = nil; c.KeyUsage = 0 }),
		"read when ended": authoritytest.Client(t, now, &key.PublicKey, func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) })} {
		if _, err := policy.ReadNetworkCertificate(data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := func(edit func(c *x509.Certificate)) []byte { return authoritytest.Client(t, now, &key.PublicKey, edit) }
	for name, data := range map[string][]byte{
		"nothing": nil, "text": []byte("bonjour"), "two": []byte(asPEM(good) + asPEM(good)),
		"private key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: good}),
		"RSA":         authoritytest.Client(t, now, &rsaKey.PublicKey, nil), "P-384": authoritytest.Client(t, now, &p384.PublicKey, nil),
		"authority":    client(func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true }),
		"server only":  client(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }),
		"no signature": client(func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyAgreement }),
		"no name":      client(func(c *x509.Certificate) { c.DNSNames, c.Subject = nil, pkix.Name{} }),
		"too large": client(func(c *x509.Certificate) {
			c.Subject.Organization = []string{strings.Repeat("a", policy.MaxNetworkCertificate)}
		}),
		"large file": []byte(asPEM(good) + strings.Repeat("\n", 17<<10)),
	} {
		if _, err := policy.ReadNetworkCertificate(data); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestNetworkIdentity(t *testing.T) {
	for want, c := range map[string]*x509.Certificate{
		"poste.example.org": {DNSNames: []string{"poste.example.org"}, EmailAddresses: []string{"a@example.org"}, Subject: pkix.Name{CommonName: "cn"}},
		"a@example.org":     {EmailAddresses: []string{"a@example.org"}, Subject: pkix.Name{CommonName: "cn"}},
		"cn":                {DNSNames: []string{"a\nidentity=b"}, URIs: []*url.URL{{}}, Subject: pkix.Name{CommonName: "cn"}},
		"":                  {Subject: pkix.Name{CommonName: " "}},
	} {
		if got := policy.NetworkIdentity(c); got != want {
			t.Errorf("%q, not %q", got, want)
		}
	}
}

func TestNetworkCertificateInForce(t *testing.T) {
	now := time.Now()
	c := &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	if err := policy.NetworkCertificateInForce(c, now); err != nil {
		t.Fatal(err)
	}
	if err := policy.NetworkCertificateInForce(c, now.Add(2*time.Hour)); !policy.ErrNetworkCertificateExpired(err) {
		t.Fatalf("ended: %v", err)
	}
	if err := policy.NetworkCertificateInForce(c, now.Add(-2*time.Hour)); err == nil || policy.ErrNetworkCertificateExpired(err) {
		t.Fatalf("to come: %v", err)
	}
}

func TestConfiguredNetworkCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := asPEM(authoritytest.Client(t, time.Now(), &key.PublicKey, nil))
	p := policy.Computer{NetworkCertificate: &policy.Setting[string]{Value: good}}
	if err := p.Validate(); err != nil || p.NetworkCertificateNow() != good {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "bonjour", good + good} {
		if (policy.Computer{NetworkCertificate: &policy.Setting[string]{Value: bad}}).Validate() == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAsksNetworkCertificate(t *testing.T) {
	wifi := func(method string) policy.Policy {
		return policy.Policy{WiFiNetworks: map[string]policy.Setting[policy.OrgWiFi]{"bureau": {Value: policy.OrgWiFi{SSID: "Bureau", Security: "enterprise", Enterprise: &policy.EnterpriseAuth{Method: method, Domain: "radius.example.org"}}}}}
	}
	cable := func(method string) policy.Policy {
		return policy.Policy{CableAccount: &policy.Setting[policy.EnterpriseAuth]{Value: policy.EnterpriseAuth{Method: method, Domain: "radius.example.org"}}}
	}
	if !wifi("tls").AsksNetworkCertificate() || !cable("tls").AsksNetworkCertificate() || wifi("peap").AsksNetworkCertificate() || cable("ttls").AsksNetworkCertificate() {
		t.Fatal("asked by the wrong networks")
	}
	// The domain of the server is asked there as elsewhere.
	p := cable("tls")
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.CableAccount.Value.Domain = ""
	if p.Validate() == nil {
		t.Fatal("no proof of the server asked")
	}
}
