package orgca

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"
)

var testNow = time.Unix(1_800_000_000, 0)

func newCA(t *testing.T) Authority {
	t.Helper()
	a, err := NewAuthority("Organisation", testNow.Add(-time.Hour), testNow.Add(10*365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func newSigner(t *testing.T, a Authority, from, until time.Time) Signer {
	t.Helper()
	s, err := a.NewSigner("MDM", from, until)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Check(); err != nil {
		t.Fatal(err)
	}
	return s
}

func at(lists *Lists) At { return At{Now: testNow, Lists: lists} }

func TestVerifyChain(t *testing.T) {
	ca := newCA(t)
	s := newSigner(t, ca, testNow.Add(-time.Minute), testNow.Add(time.Hour))
	authorities := [][]byte{ca.Certificate}
	key, err := Verify(s.Certificate, authorities, at(nil))
	if err != nil || !key.Equal(s.Key.Public()) {
		t.Fatalf("valid chain refused: %v", err)
	}
	// Named among others, the CA still certifies it.
	other := newCA(t)
	if _, err := Verify(s.Certificate, [][]byte{other.Certificate, ca.Certificate}, at(nil)); err != nil {
		t.Fatalf("CA second in the list refused: %v", err)
	}
	t.Run("unknown authority", func(t *testing.T) {
		if _, err := Verify(s.Certificate, [][]byte{other.Certificate}, at(nil)); !errors.Is(err, ErrUnknownAuthority) {
			t.Fatalf("certificate of another CA accepted: %v", err)
		}
	})
	t.Run("expired", func(t *testing.T) {
		if _, err := Verify(s.Certificate, authorities, At{Now: testNow.Add(2 * time.Hour)}); !errors.Is(err, ErrExpired) {
			t.Fatalf("expired certificate accepted: %v", err)
		}
		if _, err := Verify(s.Certificate, authorities, At{Now: testNow.Add(-time.Hour)}); !errors.Is(err, ErrExpired) {
			t.Fatalf("certificate not valid yet accepted: %v", err)
		}
		// Kept, read again: its chain alone.
		if _, err := Verify(s.Certificate, authorities, Kept); err != nil {
			t.Fatalf("kept certificate refused: %v", err)
		}
	})
	t.Run("authorities", func(t *testing.T) {
		for name, list := range map[string][][]byte{
			"none":      nil,
			"twice":     {ca.Certificate, ca.Certificate},
			"too many":  {newCA(t).Certificate, newCA(t).Certificate, newCA(t).Certificate, newCA(t).Certificate, ca.Certificate},
			"the leaf":  {s.Certificate},
			"malformed": {ca.Certificate[:len(ca.Certificate)-1]},
		} {
			if _, err := Verify(s.Certificate, list, at(nil)); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})
	t.Run("a CA as a signing key", func(t *testing.T) {
		if _, err := Verify(ca.Certificate, authorities, at(nil)); err == nil {
			t.Fatal("a CA accepted as a signing key")
		}
	})
}

func TestReplacedKeyNeedsNoNewAuthority(t *testing.T) {
	ca := newCA(t)
	first := newSigner(t, ca, testNow.Add(-time.Minute), testNow.Add(time.Hour))
	second := newSigner(t, ca, testNow.Add(-time.Minute), testNow.Add(time.Hour))
	serial, err := SerialNumber(first.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := ca.Revoke(big.NewInt(1), []*big.Int{serial}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	lists, changed, err := (*Lists)(nil).Merge([][]byte{ca.Certificate}, [][]byte{crl})
	if err != nil || !changed {
		t.Fatalf("list refused: %v", err)
	}
	if _, err := Verify(first.Certificate, [][]byte{ca.Certificate}, at(lists)); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked key accepted: %v", err)
	}
	if !lists.Revokes([][]byte{ca.Certificate}, first.Certificate) || lists.Revokes([][]byte{ca.Certificate}, second.Certificate) {
		t.Fatal("Revokes wrong")
	}
	if _, err := Verify(second.Certificate, [][]byte{ca.Certificate}, at(lists)); err != nil {
		t.Fatalf("new key of the same CA refused: %v", err)
	}
}

func TestListsKeepTheMostRecent(t *testing.T) {
	ca := newCA(t)
	authorities := [][]byte{ca.Certificate}
	s := newSigner(t, ca, testNow.Add(-time.Minute), testNow.Add(time.Hour))
	serial, _ := SerialNumber(s.Certificate)
	empty1, err := ca.Revoke(big.NewInt(1), nil, testNow)
	if err != nil {
		t.Fatal(err)
	}
	revoking2, err := ca.Revoke(big.NewInt(2), []*big.Int{serial}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	lists, _, err := (*Lists)(nil).Merge(authorities, [][]byte{revoking2})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("older refused", func(t *testing.T) {
		next, changed, err := lists.Merge(authorities, [][]byte{empty1})
		if err != nil || changed || next.Number(ca.Key.Public().(ed25519.PublicKey)).Int64() != 2 {
			t.Fatalf("an older list replaced the kept one: %v %v", changed, err)
		}
		if _, err := Verify(s.Certificate, authorities, at(next)); !errors.Is(err, ErrRevoked) {
			t.Fatal("an older list lifted a revocation")
		}
		// The same again changes nothing either.
		if _, changed, _ := lists.Merge(authorities, [][]byte{revoking2}); changed {
			t.Fatal("the same list counted as newer")
		}
	})
	t.Run("other authority ignored", func(t *testing.T) {
		other := newCA(t)
		foreign, err := other.Revoke(big.NewInt(9), []*big.Int{serial}, testNow)
		if err != nil {
			t.Fatal(err)
		}
		next, changed, err := (*Lists)(nil).Merge(authorities, [][]byte{foreign})
		if err != nil || changed || len(next.Raw()) != 0 {
			t.Fatalf("list of another CA kept: %v %v", changed, err)
		}
		if _, err := Verify(s.Certificate, authorities, at(next)); err != nil {
			t.Fatalf("list of another CA revoked: %v", err)
		}
	})
	t.Run("kept read again", func(t *testing.T) {
		var raws [][]byte
		for _, raw := range lists.Raw() {
			raws = append(raws, raw)
		}
		again, err := ReadLists(authorities, raws)
		if err != nil || again.Number(ca.Key.Public().(ed25519.PublicKey)).Int64() != 2 {
			t.Fatalf("kept lists not read: %v", err)
		}
		if _, err := ReadLists(authorities, [][]byte{revoking2, empty1}); err == nil {
			t.Fatal("two kept lists of one CA read")
		}
		if _, err := ReadLists([][]byte{newCA(t).Certificate}, raws); err == nil {
			t.Fatal("kept list of a CA not named read")
		}
	})
	t.Run("malformed refused", func(t *testing.T) {
		for name, raw := range map[string][]byte{
			"truncated": revoking2[:len(revoking2)-1],
			"too large": make([]byte, MaxRevocationList+1),
		} {
			if _, _, err := lists.Merge(authorities, [][]byte{raw}); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
		many := make([][]byte, MaxRevocationLists+1)
		for i := range many {
			many[i] = empty1
		}
		if _, _, err := lists.Merge(authorities, many); err == nil {
			t.Error("too many lists accepted")
		}
	})
	t.Run("critical extension", func(t *testing.T) {
		ca2, _ := ca.Check()
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(5), ThisUpdate: testNow, NextUpdate: testNow.Add(time.Hour),
			// A delta list indicator.
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: []byte{2, 1, 1}}},
		}, ca2, ca.Key)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := lists.Merge(authorities, [][]byte{der}); err == nil {
			t.Fatal("a delta list accepted")
		}
	})
}

// trapped makes a certificate from template, its key of the kind of
// public, certified by ca.
func trapped(t *testing.T, ca Authority, template *x509.Certificate, public any) []byte {
	t.Helper()
	parent, err := ca.Check()
	if err != nil {
		t.Fatal(err)
	}
	if template.SerialNumber == nil {
		template.SerialNumber = big.NewInt(77)
	}
	template.NotBefore, template.NotAfter = testNow.Add(-time.Minute), testNow.Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestTrappedCertificatesRefused(t *testing.T) {
	ca := newCA(t)
	authorities := [][]byte{ca.Certificate}
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, der := range map[string][]byte{
		"too large": trapped(t, ca, &x509.Certificate{KeyUsage: signingUsage,
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: make([]byte, MaxCertificate)}}}, public),
		"another algorithm":   trapped(t, ca, &x509.Certificate{KeyUsage: signingUsage}, &ecKey.PublicKey),
		"certificate signing": trapped(t, ca, &x509.Certificate{KeyUsage: signingUsage | x509.KeyUsageCertSign}, public),
		"key encipherment":    trapped(t, ca, &x509.Certificate{KeyUsage: signingUsage | x509.KeyUsageKeyEncipherment}, public),
		"no usage":            trapped(t, ca, &x509.Certificate{}, public),
		"TLS server":          trapped(t, ca, &x509.Certificate{KeyUsage: signingUsage, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, public),
		"a CA":                trapped(t, ca, &x509.Certificate{KeyUsage: authorityUsage, BasicConstraintsValid: true, IsCA: true}, public),
		"unknown critical extension": trapped(t, ca, &x509.Certificate{KeyUsage: signingUsage,
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 2}, Critical: true, Value: []byte{5, 0}}}}, public),
	} {
		if _, err := Verify(der, authorities, at(nil)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The control: the same way, a good one passes.
	if _, err := Verify(trapped(t, ca, &x509.Certificate{KeyUsage: signingUsage}, public), authorities, at(nil)); err != nil {
		t.Fatalf("good certificate refused: %v", err)
	}
}

func TestTrappedAuthoritiesRefused(t *testing.T) {
	selfSigned := func(template *x509.Certificate, public, key any) []byte {
		template.SerialNumber = big.NewInt(1)
		template.Subject = pkix.Name{CommonName: "CA"}
		template.NotBefore, template.NotAfter = testNow.Add(-time.Hour), testNow.Add(time.Hour)
		template.BasicConstraintsValid = true
		der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	public, key, _ := ed25519.GenerateKey(rand.Reader)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, der := range map[string][]byte{
		"another algorithm": selfSigned(&x509.Certificate{IsCA: true, MaxPathLenZero: true, KeyUsage: authorityUsage}, &ecKey.PublicKey, ecKey),
		"CAs below it":      selfSigned(&x509.Certificate{IsCA: true, MaxPathLen: 1, KeyUsage: authorityUsage}, public, key),
		"no list signing":   selfSigned(&x509.Certificate{IsCA: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}, public, key),
		"signing too":       selfSigned(&x509.Certificate{IsCA: true, MaxPathLenZero: true, KeyUsage: authorityUsage | x509.KeyUsageDigitalSignature}, public, key),
		"not a CA":          selfSigned(&x509.Certificate{KeyUsage: authorityUsage}, public, key),
		"unknown critical extension": selfSigned(&x509.Certificate{IsCA: true, MaxPathLenZero: true, KeyUsage: authorityUsage,
			ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 2}, Critical: true, Value: []byte{5, 0}}}}, public, key),
	} {
		if _, err := ParseAuthority(der); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseAuthority(selfSigned(&x509.Certificate{IsCA: true, MaxPathLenZero: true, KeyUsage: authorityUsage}, public, key)); err != nil {
		t.Fatalf("good CA refused: %v", err)
	}
}
