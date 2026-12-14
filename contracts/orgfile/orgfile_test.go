package orgfile

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
)

var now = time.Unix(1_800_000_000, 0)

func key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

func mdm(t *testing.T) *enrollmentv1.Mdm {
	t.Helper()
	public, private := key(t)
	encryption, err := KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return &enrollmentv1.Mdm{Origin: "https://mdm.example.org", EncryptionKey: encryption.PublicKey().Bytes(), TlsAuthorityDer: der}
}

func TestWithoutMDM(t *testing.T) {
	public, private := key(t)
	org := &enrollmentv1.Organization{SigningKey: public, ComputerConfiguration: []byte(`{"imposed":true}`)}
	raw, err := Sign(org, private, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Read(raw, now)
	if err != nil || f.Mdm != nil || string(f.ComputerConfiguration) != `{"imposed":true}` || f.FormerSigningKey != nil {
		t.Fatal(f, err)
	}
	for i := range raw {
		altered := append([]byte(nil), raw...)
		altered[i] ^= 1
		if _, err := Read(altered, now); err == nil {
			t.Fatalf("byte %d altered, accepted", i)
		}
	}
	_, otherPrivate := key(t)
	if _, err := Sign(org, otherPrivate, nil, now); err == nil {
		t.Fatal("signed by a key the file does not carry")
	}
	org.ComputerConfiguration = []byte(`{"unknown":1}`)
	if _, err := Sign(org, private, nil, now); err == nil {
		t.Fatal("invalid configuration accepted")
	}
}

func TestMDM(t *testing.T) {
	public, private := key(t)
	org := &enrollmentv1.Organization{SigningKey: public, Mdm: mdm(t)}
	raw, err := Sign(org, private, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Read(raw, now.Add(time.Hour)); err == nil {
		t.Fatal("accepted an expired TLS authority")
	}
	for _, origin := range []string{"http://mdm.example.org", "https://name@mdm.example.org", "https://mdm.example.org/another", "https://mdm.example.org?other=1"} {
		org.Mdm.Origin = origin
		if _, err := Sign(org, private, nil, now); err == nil {
			t.Errorf("accepted origin %q", origin)
		}
	}
}

func TestContinues(t *testing.T) {
	oldPublic, oldPrivate := key(t)
	newPublic, newPrivate := key(t)
	read := func(org *enrollmentv1.Organization, k, former ed25519.PrivateKey) *File {
		t.Helper()
		raw, err := Sign(org, k, former, now)
		if err != nil {
			t.Fatal(err)
		}
		f, err := Read(raw, now)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	sealed := read(&enrollmentv1.Organization{SigningKey: oldPublic}, oldPrivate, nil)
	same := read(&enrollmentv1.Organization{SigningKey: oldPublic, ComputerConfiguration: []byte(`{}`)}, oldPrivate, nil)
	rotated := read(&enrollmentv1.Organization{SigningKey: newPublic}, newPrivate, oldPrivate)
	stranger := read(&enrollmentv1.Organization{SigningKey: newPublic}, newPrivate, nil)
	if !same.Continues(sealed) || !rotated.Continues(sealed) || stranger.Continues(sealed) {
		t.Fatal(same.Continues(sealed), rotated.Continues(sealed), stranger.Continues(sealed))
	}
	thirdPublic, thirdPrivate := key(t)
	twice := read(&enrollmentv1.Organization{SigningKey: thirdPublic}, thirdPrivate, newPrivate)
	if twice.Continues(sealed) {
		t.Fatal("two changes of key accepted")
	}
	if _, err := Sign(&enrollmentv1.Organization{SigningKey: oldPublic}, oldPrivate, oldPrivate, now); err == nil {
		t.Fatal("former key equal to the key accepted")
	}
	// Never older: a file signed before does not take a later one's place.
	raw, err := Sign(&enrollmentv1.Organization{SigningKey: oldPublic}, oldPrivate, nil, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	older, err := Read(raw, now)
	if err != nil {
		t.Fatal(err)
	}
	if older.Continues(sealed) || !sealed.Continues(older) {
		t.Fatal("older file accepted")
	}
}
