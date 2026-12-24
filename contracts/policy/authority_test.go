package policy_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
)

// policyWith is a policy whose Wi-Fi and cable are proved by ca.
func policyWith(t *testing.T, ca string) (policy.Policy, error) {
	t.Helper()
	e := map[string]string{"method": "peap", "domain": "radius.example.org", "ca": ca}
	data, err := json.Marshal(map[string]any{
		"wifiNetworks": map[string]any{"bureau": map[string]any{"value": map[string]any{"ssid": "Bureau", "security": "enterprise", "enterprise": e}}},
		"cableAccount": map[string]any{"value": e}})
	if err != nil {
		t.Fatal(err)
	}
	return policy.Parse(data)
}

func TestAuthority(t *testing.T) {
	now := time.Now()
	der := authoritytest.Root(t, now, nil)
	p, err := policyWith(t, policy.AuthorityPEM(der))
	if err != nil {
		t.Fatal(err)
	}
	if got := p.CableAccount.Value.Authority(); string(got) != string(der) {
		t.Fatal("another authority")
	}
	if (policy.EnterpriseAuth{}).Authority() != nil {
		t.Fatal("authority without one")
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Skip(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "Racine"}}
	child := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Intermédiaire"}, NotBefore: now, NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	intermediate, err := x509.CreateCertificate(rand.Reader, child, parent, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	for name, der := range map[string][]byte{
		"not an authority": authoritytest.Root(t, now, func(c *x509.Certificate) { c.IsCA = false }),
		"signs nothing":    authoritytest.Root(t, now, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }),
		"intermediate":     intermediate,
		"too large": authoritytest.Root(t, now, func(c *x509.Certificate) {
			c.Subject.Organization = []string{strings.Repeat("a", policy.MaxAuthority)}
		}),
		"small key": authoritytest.RootOf(t, now, small, nil),
		"trailing":  append(append([]byte{}, der...), 0),
		"garbage":   []byte("certificat"),
	} {
		if _, err := policy.CheckAuthority(der); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := policyWith(t, policy.AuthorityPEM(der)); err == nil {
			t.Errorf("%s: accepted in a policy", name)
		}
	}
	text := policy.AuthorityPEM(der)
	for name, ca := range map[string]string{
		"two":         text + text,
		"text before": "Autorité\n" + text,
		"not PEM":     string(der),
		"a key":       string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	} {
		if _, err := policyWith(t, ca); err == nil {
			t.Errorf("%s: accepted in a policy", name)
		}
	}
	// The domain stays required with an authority.
	if _, err := policy.Parse([]byte(`{"cableAccount":{"value":{"method":"peap","domain":"","ca":` + quote(text) + `}}}`)); err == nil {
		t.Error("authority without a domain")
	}
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }

// A file of a key gives its certificate alone, in either form.
func TestReadAuthority(t *testing.T) {
	der := authoritytest.Root(t, time.Now(), nil)
	text := policy.AuthorityPEM(der)
	for name, data := range map[string]string{"DER": string(der), "PEM": text, "text before": "Autorité\n" + text} {
		if got, err := policy.ReadAuthority([]byte(data)); err != nil || got != text {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	for name, data := range map[string]string{"empty": "", "two": text + text, "large": text + strings.Repeat("\n", 16<<10),
		"key beside": text + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"} {
		if _, err := policy.ReadAuthority([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Expired, an authority already given stays readable; a new one is refused.
func TestAuthorityDates(t *testing.T) {
	now := time.Now()
	good := policy.AuthorityPEM(authoritytest.Root(t, now, nil))
	past := policy.AuthorityPEM(authoritytest.Root(t, now, func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) }))
	early := policy.AuthorityPEM(authoritytest.Root(t, now, func(c *x509.Certificate) { c.NotBefore = now.Add(time.Minute) }))
	read := func(ca string) policy.Policy {
		p, err := policyWith(t, ca)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := read(good).CheckNewAuthorities(policy.Policy{}, now); err != nil {
		t.Error(err)
	}
	for _, ca := range []string{past, early} {
		if read(ca).CheckNewAuthorities(read(good), now) == nil {
			t.Error("authority out of its dates accepted")
		}
		if err := read(ca).CheckNewAuthorities(read(ca), now); err != nil {
			t.Error("authority already given refused:", err)
		}
	}
}
