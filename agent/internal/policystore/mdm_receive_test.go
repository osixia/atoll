package policystore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

// mdmOf is the MDM an organization file names, at origin.
func mdmOf(t *testing.T, origin string) *enrollmentv1.Mdm {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.AddDate(0, 0, -1), NotAfter: now.AddDate(1, 0, 0),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return &enrollmentv1.Mdm{Origin: origin, EncryptionKey: encryption.PublicKey().Bytes(), ExchangeKey: exchange.PublicKey().Bytes(), TlsAuthorityDer: der}
}

func orgFile(t *testing.T, authorities [][]byte, signer orgca.Signer, origin string, at time.Time) []byte {
	t.Helper()
	raw, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: authorities, Mdm: mdmOf(t, origin)}, signer, at)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signedBy(t *testing.T, signer orgca.Signer, kind string, revision uint64, document any) []byte {
	t.Helper()
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: kind, Revision: revision, Document: data}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const logo = "data:image/png;base64,iVBORw0KGgo="

// A new organization file with the documents of the MDM (ARCHITECTURE.md
// 6.0, « Autorités »): taken without a new enrollment when signed under a
// CA the computer knows, not older, its key valid and not revoked; a CA
// changed in two files, the documents kept under the former staying in
// force; everything else refused, nothing changed.
func TestReceiveMDMOrganizationFile(t *testing.T) {
	org := orgcatest.New()
	anchor := policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-01"}
	now := time.Now()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallMDM(anchor, [][]byte{
		signedBy(t, org.Signer, policy.MDMOrganization, 1, policy.Organization{Name: "Orga"}),
		signedBy(t, org.Signer, policy.MDMComputer, 1, policy.Computer{}),
	}, nil, now); err != nil {
		t.Fatal(err)
	}
	// The file of the enrollment, kept outside of the store.
	enrolled := orgFile(t, org.Authorities(), org.Signer, "https://mdm.example.org", now.Add(-2*time.Hour))
	refused := func(name string, r MDMReceived, want error) {
		t.Helper()
		before := s.MDMFile()
		r.Now, r.Kept = now, enrolled
		if changed, _, err := s.ReceiveMDM(r); changed || err == nil || want != nil && !errors.Is(err, want) {
			t.Fatalf("%s: %v %v", name, changed, err)
		}
		if !bytes.Equal(s.MDMFile(), before) {
			t.Fatalf("%s: the file kept changed", name)
		}
	}
	// Older than the file of the enrollment.
	refused("older than the enrollment", MDMReceived{File: orgFile(t, org.Authorities(), org.Signer, "https://mdm.example.org", now.Add(-3*time.Hour))}, orgfile.ErrOlder)

	// The same CA, the logo changed in the document of the organization.
	same := orgFile(t, org.Authorities(), org.Signer, "https://mdm.example.org", now.Add(-time.Hour))
	changed, change, err := s.ReceiveMDM(MDMReceived{File: same, Kept: enrolled, Documents: [][]byte{
		signedBy(t, org.Signer, policy.MDMOrganization, 2, policy.Organization{Name: "Orga", Logo: logo}),
	}, Now: now})
	if err != nil || !changed || !change.Replaced || change.Authorities || change.Origin {
		t.Fatalf("same CA: %v %+v %v", changed, change, err)
	}
	if s.Organization().Logo != logo || !bytes.Equal(s.MDMFile(), same) {
		t.Fatal("logo or file not taken")
	}
	// The same again: nothing.
	if changed, _, err := s.ReceiveMDM(MDMReceived{File: same, Now: now}); changed || err != nil {
		t.Fatal("same file again:", changed, err)
	}

	// A key replaced under the same CA, the MDM moved.
	replacement := org.NewSigner()
	moved := orgFile(t, org.Authorities(), replacement, "https://mdm2.example.org", now.Add(-50*time.Minute))
	if changed, change, err := s.ReceiveMDM(MDMReceived{File: moved, Documents: [][]byte{signedBy(t, replacement, policy.MDMComputer, 2, policy.Computer{})}, Now: now}); err != nil || !changed || !change.Origin || change.Authorities {
		t.Fatalf("key replaced: %v %+v %v", changed, change, err)
	}
	// Older than the one kept now.
	refused("older", MDMReceived{File: orgFile(t, org.Authorities(), org.Signer, "https://mdm.example.org", now.Add(-55*time.Minute))}, orgfile.ErrOlder)
	// An unknown CA.
	stranger := orgcatest.New()
	refused("unknown CA", MDMReceived{File: orgFile(t, stranger.Authorities(), stranger.Signer, "https://mdm.example.org", now)}, orgfile.ErrOtherOrganization)
	// A key revoked, by the list that comes with it.
	serial, err := orgca.SerialNumber(replacement.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	list, err := org.Authority.Revoke(big.NewInt(1), []*big.Int{serial}, now)
	if err != nil {
		t.Fatal(err)
	}
	refused("revoked key", MDMReceived{File: orgFile(t, org.Authorities(), replacement, "https://mdm2.example.org", now), Lists: [][]byte{list}}, orgca.ErrRevoked)
	// Without an MDM: leaving it takes a new installation.
	without, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: org.Authorities()}, org.Signer, now)
	if err != nil {
		t.Fatal(err)
	}
	refused("without an MDM", MDMReceived{File: without}, ErrMDMLeft)

	// A CA changed: the second file alone refused, then the first, signed
	// under the former, naming both, with the list of the former.
	next := orgcatest.New()
	refused("second file first", MDMReceived{File: orgFile(t, next.Authorities(), next.Signer, "https://mdm2.example.org", now)}, orgfile.ErrOtherOrganization)
	both := orgFile(t, append(org.Authorities(), next.Authorities()...), org.Signer, "https://mdm2.example.org", now.Add(-40*time.Minute))
	if changed, change, err := s.ReceiveMDM(MDMReceived{File: both, Lists: [][]byte{list}, Documents: [][]byte{signedBy(t, next.Signer, policy.MDMComputer, 3, policy.Computer{})}, Now: now}); err != nil || !changed || !change.Authorities {
		t.Fatalf("first file: %v %+v %v", changed, change, err)
	}
	if lists := s.mdm.lists.Raw(); len(lists) != 1 {
		t.Fatal("list of the former not kept", len(lists))
	}
	only := orgFile(t, next.Authorities(), next.Signer, "https://mdm2.example.org", now.Add(-30*time.Minute))
	if changed, change, err := s.ReceiveMDM(MDMReceived{File: only, Now: now}); err != nil || !changed || !change.Authorities {
		t.Fatalf("second file: %v %+v %v", changed, change, err)
	}
	// The list of the former gone; the document of the organization,
	// signed under it, in force still, after a start too.
	if lists := s.mdm.lists.Raw(); len(lists) != 0 {
		t.Fatal("list of a CA no longer named kept")
	}
	if entries, err := os.ReadDir(filepath.Join(dir, mdmDir, revocationDir)); err == nil && len(entries) != 0 {
		t.Fatal("list of a CA no longer named left on the disk")
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("documents under the CA retired refused at a start: %v", err)
	}
	if again.Organization().Logo != logo || !bytes.Equal(again.MDMFile(), only) || len(again.mdm.anchor.Retired) != 1 {
		t.Fatal("documents or file kept lost at a start")
	}
	// A document under the former CA no longer comes; the next under the
	// new, even of a lower revision, takes the place of the one kept, and
	// the former CA goes with it.
	if _, _, err := again.ReceiveMDM(MDMReceived{Documents: [][]byte{signedBy(t, org.Signer, policy.MDMOrganization, 9, policy.Organization{Name: "Autre"})}, Now: now}); err == nil {
		t.Fatal("document under a CA retired accepted")
	}
	if changed, _, err := again.ReceiveMDM(MDMReceived{Documents: [][]byte{signedBy(t, next.Signer, policy.MDMOrganization, 1, policy.Organization{Name: "Orga 2"})}, Now: now}); err != nil || !changed {
		t.Fatalf("replacement under the new CA: %v %v", changed, err)
	}
	if again.Organization().Name != "Orga 2" || len(again.mdm.anchor.Retired) != 0 {
		t.Fatal("document under the former CA not replaced", again.mdm.anchor.Retired)
	}
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
}

// A cut while a file is taken: the set kept stays whole, the former or
// the new, never mixed; the same received again ends it.
func TestReceiveMDMCut(t *testing.T) {
	org := orgcatest.New()
	anchor := policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-01"}
	now := time.Now()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallMDM(anchor, [][]byte{signedBy(t, org.Signer, policy.MDMComputer, 1, policy.Computer{})}, nil, now); err != nil {
		t.Fatal(err)
	}
	next := orgcatest.New()
	both := orgFile(t, append(org.Authorities(), next.Authorities()...), org.Signer, "https://mdm.example.org", now)
	// The staging cannot be made: nothing is written.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	_, _, err = s.ReceiveMDM(MDMReceived{File: both, Now: now})
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err == nil {
		t.Skip("the directory is writable anyway (root)")
	}
	again, err := Open(dir)
	if err != nil || again.MDMFile() != nil || len(again.mdm.anchor.Authorities) != 1 {
		t.Fatal("former set not whole", err)
	}
	// A staging left by a cut before the rename is not the set.
	if err := os.Mkdir(filepath.Join(dir, ".mdm-cut"), 0o700); err != nil {
		t.Fatal(err)
	}
	if again, err = Open(dir); err != nil || again.MDMFile() != nil {
		t.Fatal("staging taken for the set", err)
	}
	if changed, _, err := again.ReceiveMDM(MDMReceived{File: both, Now: now}); err != nil || !changed {
		t.Fatal(changed, err)
	}
	after, err := Open(dir)
	if err != nil || !bytes.Equal(after.MDMFile(), both) || len(after.mdm.anchor.Authorities) != 2 {
		t.Fatal("new set not whole", err)
	}
	// The file kept is checked against the anchor: one put in place of it
	// refuses the start, as any document that does not check.
	other := orgFile(t, org.Authorities(), org.Signer, "https://mdm.example.org", now)
	if err := os.WriteFile(filepath.Join(dir, mdmDir, mdmOrgFile), other, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("file replaced on the disk accepted")
	}
}

// Received with a new organization file, a setting locked for everyone
// clears the lift of the administrator, as at an installation.
func TestReceiveMDMLockAllClears(t *testing.T) {
	s, _ := liftedStore(t)
	file := orgFile(t, testAnchor.Authorities, testMDMKey, "https://mdm.example.org", time.Now())
	if changed, _, err := s.ReceiveMDM(MDMReceived{File: file, Documents: [][]byte{personDoc(t, 2, policy.LockAll)}, Now: time.Now()}); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if s.people["p1"].Lifted != nil || s.people["p1"].Camera != nil {
		t.Fatalf("lift kept %+v", s.people["p1"])
	}
}

// A revocation alone changes nothing in force: neither a picture missing
// nor a setting made here holds it back, while a document is refused for
// each, by its reason.
func TestReceiveMDMRevocationAlone(t *testing.T) {
	org := orgcatest.New()
	anchor := policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-01"}
	now := time.Now()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	picture := []byte("picture")
	digest := sha256.Sum256(picture)
	print := hex.EncodeToString(digest[:])
	if kept, err := s.PutFile(print, 0, uint64(len(picture)), picture); err != nil || !kept {
		t.Fatal(kept, err)
	}
	if _, err := s.InstallMDM(anchor, [][]byte{
		signedBy(t, org.Signer, policy.MDMOrganization, 1, policy.Organization{Name: "Orga", Background: "sha256:" + print}),
		signedBy(t, org.Signer, policy.MDMComputer, 1, policy.Computer{}),
	}, nil, now); err != nil {
		t.Fatal(err)
	}
	computer := func(revision uint64) [][]byte {
		return [][]byte{signedBy(t, org.Signer, policy.MDMComputer, revision, policy.Computer{})}
	}
	revoke := func(number int64) {
		t.Helper()
		list, err := org.Authority.Revoke(big.NewInt(number), []*big.Int{big.NewInt(100 + number)}, now)
		if err != nil {
			t.Fatal(err)
		}
		if changed, _, err := s.ReceiveMDM(MDMReceived{Lists: [][]byte{list}, Now: now}); err != nil || !changed {
			t.Fatal("revocation held back:", changed, err)
		}
	}
	path := s.filePath(print)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	revoke(1)
	if _, _, err := s.ReceiveMDM(MDMReceived{Documents: computer(2), Now: now}); !errors.Is(err, ErrMissing) {
		t.Fatal("document taken without its picture:", err)
	}
	if err := os.WriteFile(path, picture, 0o600); err != nil {
		t.Fatal(err)
	}
	s.computer.UpdateCheckHours = &policy.Setting[int]{Value: -1}
	revoke(2)
	if _, _, err := s.ReceiveMDM(MDMReceived{Documents: computer(2), Now: now}); !errors.Is(err, ErrMDMConflict) {
		t.Fatal("document taken against a setting made here:", err)
	}
	s.computer.UpdateCheckHours = nil
	if changed, _, err := s.ReceiveMDM(MDMReceived{Documents: computer(2), Now: now}); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if _, _, err := s.ReceiveMDM(MDMReceived{Documents: [][]byte{[]byte("noise")}, Now: now}); !errors.Is(err, ErrMDMInvalid) {
		t.Fatal(err)
	}
}
