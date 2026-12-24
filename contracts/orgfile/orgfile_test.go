package orgfile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

var now = time.Unix(1_800_000_000, 0)

// authority makes a CA valid around now, wide enough for the dates of the
// tests, and a key it certifies.
func authority(t *testing.T) (orgca.Authority, orgca.Signer) {
	t.Helper()
	a, err := orgca.NewAuthority("Organisation", now.AddDate(-1, 0, 0), now.AddDate(100, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	s, err := a.NewSigner("Organisation", now.Add(-time.Hour), now.AddDate(99, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	return a, s
}

func named(a ...orgca.Authority) [][]byte {
	var out [][]byte
	for _, x := range a {
		out = append(out, x.Certificate)
	}
	return out
}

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
	exchange, err := KEM.GenerateKey()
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
	return &enrollmentv1.Mdm{Origin: "https://mdm.example.org", EncryptionKey: encryption.PublicKey().Bytes(), ExchangeKey: exchange.PublicKey().Bytes(), TlsAuthorityDer: der}
}

func TestWithoutMDM(t *testing.T) {
	ca, signer := authority(t)
	print := sha256.Sum256([]byte("manifest"))
	org := &enrollmentv1.Organization{Authorities: named(ca), ExportManifest: print[:]}
	raw, err := Sign(org, signer, now)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Read(raw, now)
	if err != nil || f.Mdm != nil || !bytes.Equal(f.ExportManifest, print[:]) || !bytes.Equal(f.Certificate, signer.Certificate) {
		t.Fatal(f, err)
	}
	for i := range raw {
		altered := append([]byte(nil), raw...)
		altered[i] ^= 1
		if _, err := Read(altered, now); err == nil {
			t.Fatalf("byte %d altered, accepted", i)
		}
	}
	other, otherSigner := authority(t)
	if _, err := Sign(org, otherSigner, now); err == nil {
		t.Fatal("signed by a key no CA of the file certifies")
	}
	if _, err := Sign(&enrollmentv1.Organization{}, signer, now); err == nil {
		t.Fatal("signed without a CA")
	}
	// Named with another, the CA still certifies its key.
	if _, err := Sign(&enrollmentv1.Organization{Authorities: named(other, ca)}, signer, now); err != nil {
		t.Fatal(err)
	}
	// The certificate of another key of the same CA does not carry the
	// signature of this one.
	envelope := new(enrollmentv1.OrganizationFile)
	if err := proto.Unmarshal(raw, envelope); err != nil {
		t.Fatal(err)
	}
	second, err := ca.NewSigner("Organisation", now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	envelope.Certificate = second.Certificate
	swapped, _ := encoding.Marshal(envelope)
	if _, err := Read(swapped, now); err == nil {
		t.Fatal("signature checked by another certificate accepted")
	}
	org.ExportManifest = print[:31]
	if _, err := Sign(org, signer, now); err == nil {
		t.Fatal("print of the export of another length accepted")
	}
	// The export is an administrator's, without an MDM only.
	org.ExportManifest, org.Mdm = print[:], mdm(t)
	if _, err := Sign(org, signer, now); err == nil {
		t.Fatal("export with an MDM accepted")
	}
}

// A file taken in is refused when the certificate of its key, or its CA,
// is not valid by the clock of the computer; kept, it is read again.
func TestAcceptCertificateDates(t *testing.T) {
	ca, err := orgca.NewAuthority("Organisation", now.Add(-time.Hour), now.AddDate(1, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ca.NewSigner("Organisation", now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Sign(&enrollmentv1.Organization{Authorities: named(ca)}, signer, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{now.Add(2 * time.Hour), now.Add(-2 * time.Minute)} {
		if _, err := Accept(raw, at); err == nil {
			t.Errorf("taken in at %v, its certificate not valid", at)
		}
		if _, err := Read(raw, at); err != nil {
			t.Errorf("kept, read at %v: %v", at, err)
		}
	}
}

func TestMDM(t *testing.T) {
	ca, signer := authority(t)
	org := &enrollmentv1.Organization{Authorities: named(ca), Mdm: mdm(t)}
	raw, err := Sign(org, signer, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Read(raw, now.Add(time.Hour)); err == nil {
		t.Fatal("accepted an expired TLS authority")
	}
	for _, origin := range []string{"http://mdm.example.org", "https://name@mdm.example.org", "https://mdm.example.org/another", "https://mdm.example.org?other=1"} {
		org.Mdm.Origin = origin
		if _, err := Sign(org, signer, now); err == nil {
			t.Errorf("accepted origin %q", origin)
		}
	}
	// Its two keys, each for its own use.
	for name, change := range map[string]func(*enrollmentv1.Mdm){
		"without an exchange key": func(m *enrollmentv1.Mdm) { m.ExchangeKey = nil },
		"without the other key":   func(m *enrollmentv1.Mdm) { m.EncryptionKey = nil },
		"one key for both":        func(m *enrollmentv1.Mdm) { m.ExchangeKey = m.EncryptionKey },
	} {
		org.Mdm = mdm(t)
		change(org.Mdm)
		if _, err := Sign(org, signer, now); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestContinues(t *testing.T) {
	ca, signer := authority(t)
	read := func(org *enrollmentv1.Organization, s orgca.Signer, at time.Time) *File {
		t.Helper()
		raw, err := Sign(org, s, at)
		if err != nil {
			t.Fatal(err)
		}
		f, err := Read(raw, now)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	sealed := read(&enrollmentv1.Organization{Authorities: named(ca)}, signer, now)
	same := read(&enrollmentv1.Organization{Authorities: named(ca), ExportManifest: make([]byte, 32)}, signer, now)
	// A key replaced: a new one the same CA certifies.
	replacement, err := ca.NewSigner("Organisation", now.Add(-time.Hour), now.AddDate(1, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	replaced := read(&enrollmentv1.Organization{Authorities: named(ca)}, replacement, now)
	stranger, strangerSigner := authority(t)
	foreign := read(&enrollmentv1.Organization{Authorities: named(stranger)}, strangerSigner, now)
	// A file that names the CA of the sealed one besides its own is not
	// enough: its key must be certified by a CA the sealed one names.
	claims := read(&enrollmentv1.Organization{Authorities: named(stranger, ca)}, strangerSigner, now)
	if !same.Continues(sealed) || !replaced.Continues(sealed) || foreign.Continues(sealed) || claims.Continues(sealed) {
		t.Fatal(same.Continues(sealed), replaced.Continues(sealed), foreign.Continues(sealed), claims.Continues(sealed))
	}
	// A CA changed: first a file signed by a key of the former, naming
	// both, then one signed by a key of the new, naming it alone.
	next, nextSigner := authority(t)
	both := read(&enrollmentv1.Organization{Authorities: named(ca, next)}, signer, now)
	only := read(&enrollmentv1.Organization{Authorities: named(next)}, nextSigner, now)
	if !both.Continues(sealed) || !only.Continues(both) || only.Continues(sealed) {
		t.Fatal("change of CA", both.Continues(sealed), only.Continues(both), only.Continues(sealed))
	}
	// Never older: a file signed before does not take a later one's place.
	older := read(&enrollmentv1.Organization{Authorities: named(ca)}, signer, now.Add(-time.Hour))
	if older.Continues(sealed) || !sealed.Continues(older) {
		t.Fatal("older file accepted")
	}
}

func TestAdministratorCode(t *testing.T) {
	if _, err := AdministratorCodePrint("trop court"); err == nil {
		t.Fatal("short code accepted")
	}
	code := "un code administrateur long"
	print, err := AdministratorCodePrint(code)
	if err != nil {
		t.Fatal(err)
	}
	if !AdministratorCodeMatches(print, code) || AdministratorCodeMatches(print, code+"x") || AdministratorCodeMatches(print[:47], code) {
		t.Fatal("print does not tell its code alone")
	}
	ca, signer := authority(t)
	org := &enrollmentv1.Organization{Authorities: named(ca), AdministratorCode: print}
	raw, err := Sign(org, signer, now)
	if err != nil {
		t.Fatal(err)
	}
	if f, err := Read(raw, now); err != nil || !bytes.Equal(f.AdministratorCode, print) {
		t.Fatal(err)
	}
	org.AdministratorCode = print[:40]
	if _, err := Sign(org, signer, now); err == nil {
		t.Fatal("print of another length accepted")
	}
	org.AdministratorCode, org.Mdm = print, mdm(t)
	if _, err := Sign(org, signer, now); err == nil {
		t.Fatal("initial administrator code with an MDM accepted")
	}
}

// A file dated past the clock and its margin is refused where it is taken
// in, never where it is kept and read again.
func TestAcceptDate(t *testing.T) {
	ca, signer := authority(t)
	org := &enrollmentv1.Organization{Authorities: named(ca)}
	for _, c := range []struct {
		signed time.Time
		taken  bool
	}{
		{now, true}, {now.Add(MaxAhead), true}, {now.Add(MaxAhead + time.Second), false}, {now.AddDate(70, 0, 0), false},
	} {
		raw, err := Sign(org, signer, c.signed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Accept(raw, now); (err == nil) != c.taken {
			t.Errorf("signed %v: %v", c.signed, err)
		}
		if _, err := Read(raw, now); err != nil {
			t.Errorf("kept, signed %v: %v", c.signed, err)
		}
	}
}

// A file for a computer that keeps one (ARCHITECTURE.md 6.0, « Autorités »):
// signed under a CA it knows, valid now, not revoked, never older; a CA
// changes in two files, the second refused without the first.
func TestFollows(t *testing.T) {
	ca, signer := authority(t)
	accept := func(org *enrollmentv1.Organization, s orgca.Signer, at time.Time) *File {
		t.Helper()
		raw, err := Sign(org, s, at)
		if err != nil {
			t.Fatal(err)
		}
		f, err := Accept(raw, now)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	kept := accept(&enrollmentv1.Organization{Authorities: named(ca)}, signer, now.Add(-30*time.Minute))
	at := orgca.At{Now: now}
	// The same CA, another export (a logo changed), or a key replaced.
	if err := accept(&enrollmentv1.Organization{Authorities: named(ca), ExportManifest: make([]byte, 32)}, signer, now).Follows(kept.Authorities, kept.SignedUnix, at); err != nil {
		t.Fatal("same CA:", err)
	}
	replacement, err := ca.NewSigner("Organisation", now.Add(-time.Hour), now.AddDate(1, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := accept(&enrollmentv1.Organization{Authorities: named(ca)}, replacement, now).Follows(kept.Authorities, kept.SignedUnix, at); err != nil {
		t.Fatal("key replaced:", err)
	}
	// A CA changed in two files; the second alone refused.
	next, nextSigner := authority(t)
	both := accept(&enrollmentv1.Organization{Authorities: named(ca, next)}, signer, now)
	only := accept(&enrollmentv1.Organization{Authorities: named(next)}, nextSigner, now)
	if err := only.Follows(kept.Authorities, kept.SignedUnix, at); !errors.Is(err, ErrOtherOrganization) {
		t.Fatal("second file without the first:", err)
	}
	if err := both.Follows(kept.Authorities, kept.SignedUnix, at); err != nil {
		t.Fatal("first file:", err)
	}
	if err := only.Follows(both.Authorities, both.SignedUnix, at); err != nil {
		t.Fatal("second file:", err)
	}
	// An unknown CA, an older file.
	stranger, strangerSigner := authority(t)
	if err := accept(&enrollmentv1.Organization{Authorities: named(stranger)}, strangerSigner, now).Follows(kept.Authorities, kept.SignedUnix, at); !errors.Is(err, ErrOtherOrganization) {
		t.Fatal("unknown CA:", err)
	}
	older := accept(&enrollmentv1.Organization{Authorities: named(ca)}, signer, now.Add(-50*time.Minute))
	if err := older.Follows(kept.Authorities, kept.SignedUnix, at); !errors.Is(err, ErrOlder) {
		t.Fatal("older file:", err)
	}
	// A key revoked by the list kept.
	serial, err := orgca.SerialNumber(replacement.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	list, err := ca.Revoke(big.NewInt(1), []*big.Int{serial}, now)
	if err != nil {
		t.Fatal(err)
	}
	lists, _, err := (*orgca.Lists)(nil).Merge(kept.Authorities, [][]byte{list})
	if err != nil {
		t.Fatal(err)
	}
	revoked := accept(&enrollmentv1.Organization{Authorities: named(ca)}, replacement, now)
	if err := revoked.Follows(kept.Authorities, kept.SignedUnix, orgca.At{Now: now, Lists: lists}); !errors.Is(err, orgca.ErrRevoked) || errors.Is(err, ErrOtherOrganization) {
		t.Fatal("revoked key:", err)
	}
}

// A field the contract does not describe refuses the file, signed as it is
// and its encoding canonical, in the MDM it names as at the top: taken in
// or read again.
func TestUnknownFieldRefused(t *testing.T) {
	a, signer := authority(t)
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
	signed := func(change func(*enrollmentv1.Organization)) []byte {
		org := &enrollmentv1.Organization{Authorities: named(a), Mdm: mdm(t), SignedUnix: now.Unix()}
		change(org)
		payload, err := encoding.Marshal(org)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := encoding.Marshal(&enrollmentv1.OrganizationFile{Payload: payload, Signature: ed25519.Sign(signer.Key, message(payload)), Certificate: signer.Certificate})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if _, err := Accept(signed(func(*enrollmentv1.Organization) {}), now); err != nil {
		t.Fatalf("without an unknown field: %v", err)
	}
	for name, change := range map[string]func(*enrollmentv1.Organization){
		"organization": func(o *enrollmentv1.Organization) { o.ProtoReflect().SetUnknown(unknown) },
		"MDM":          func(o *enrollmentv1.Organization) { o.Mdm.ProtoReflect().SetUnknown(unknown) },
	} {
		raw := signed(change)
		if _, err := Accept(raw, now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: taken in: %v", name, err)
		}
		if _, err := Read(raw, now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: read again: %v", name, err)
		}
	}
}
