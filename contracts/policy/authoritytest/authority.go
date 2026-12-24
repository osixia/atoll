// Package authoritytest makes the certificates of the private authority of
// an enterprise network (policy.CheckAuthority), for tests.
package authoritytest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// Root is a root in force at now, in DER, changed by edit when given; its
// key, that of the certificate, unless edit replaces it.
func Root(t testing.TB, now time.Time, edit func(c *x509.Certificate)) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return RootOf(t, now, key, edit)
}

// RootOf is Root for the key given.
func RootOf(t testing.TB, now time.Time, key crypto.Signer, edit func(c *x509.Certificate)) []byte {
	t.Helper()
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Autorité d’essai"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	if edit != nil {
		edit(c)
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Client is a certificate of public for the sign-in of a computer by
// certificate (policy.ReadNetworkCertificate), in force at now, in DER,
// changed by edit when given.
func Client(t testing.TB, now time.Time, public crypto.PublicKey, edit func(c *x509.Certificate)) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Autorité d’essai"}}
	c := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "poste"}, DNSNames: []string{"poste.example.org"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if edit != nil {
		edit(c)
	}
	der, err := x509.CreateCertificate(rand.Reader, c, root, public, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
