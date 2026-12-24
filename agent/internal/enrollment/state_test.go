package enrollment

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	contract "github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/orgfile"
)

func TestEnrollmentResumesAfterRestartAndConsumesResponse(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	expiry := now.Add(time.Hour)
	org := orgcatest.New()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	organization, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: org.Authorities(), Mdm: &enrollmentv1.Mdm{
		Origin: "https://mdm.example.org", EncryptionKey: encryption.PublicKey().Bytes(), ExchangeKey: exchange.PublicKey().Bytes(), TlsAuthorityDer: der,
	}}, org.Signer, now)
	if err != nil {
		t.Fatal(err)
	}
	open := func() *Store {
		t.Helper()
		store, err := OpenStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		store.SetFacts(isoFacts)
		t.Cleanup(func() { _ = store.Close() })
		return store
	}
	store := open()
	request, err := store.Start(organization, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = open()
	again, err := store.Start(organization, now)
	if err != nil || !bytes.Equal(request, again) {
		t.Fatalf("pending request changed during restart: %v", err)
	}
	config := testOrganization{key: org.Signer, authorities: org.Authorities(), file: organization}.config(t, "poste-12")
	response, err := contract.NewResponse(request, sha256.Sum256(organization), org.Signer, org.Authorities(), nil, 1, "ATOLL-12", config, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Accept(response, expiry); err == nil {
		t.Fatal("accepted an expired response for the first time")
	}
	if err := store.Accept(response, now); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = open()
	meta, got, err := store.Accepted()
	if err != nil || got.Anchor.Computer != "poste-12" || len(got.Anchor.Authorities) != 1 || !bytes.Equal(got.Anchor.Authorities[0], org.Authority.Certificate) || got.At.Now.Unix() != now.Unix() || len(got.Documents) != 3 || meta.GetRevision() != 1 {
		t.Fatalf("accepted configuration missing after restart: %v", err)
	}
	if err := store.Accept(response, expiry); err != nil {
		t.Fatalf("previously accepted response could not resume: %v", err)
	}
	digest := sha256.Sum256(request)
	if err := store.MarkApplied(digest, 2); err == nil {
		t.Fatal("committed a different revision")
	}
	if err := store.MarkApplied(digest, 1); err != nil {
		t.Fatal(err)
	}
	if err := store.Accept(response, now); err == nil {
		t.Fatal("committed response was accepted again")
	}
	state, err := store.read()
	if err != nil || state.InventoryId != "ATOLL-12" || state.Computer != "poste-12" || state.AppliedRevision != 1 || len(state.AcceptedResponse) != 0 {
		t.Fatalf("committed enrollment state is incomplete: %v", err)
	}
}

func TestEnrollmentStateRejectsLinks(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.root.Symlink("elsewhere", stateName); err != nil {
		t.Fatal(err)
	}
	if _, err := store.read(); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state link was accepted as an absent state: %v", err)
	}
}
