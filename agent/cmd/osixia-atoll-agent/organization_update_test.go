package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

// keyOrganizationExport writes on key, beside the file at, an export folder
// with the configuration of the organization o alone; the print of its
// manifest.
func keyOrganizationExport(t *testing.T, key fakeKey, at string, o policy.Organization) []byte {
	t.Helper()
	manifest, _, err := policybundle.SealArchive(policybundle.Archive{Purpose: "restore", Organization: &o}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	key[filepath.Dir(at)+"/"+installmedia.OrganizationExportDir+"/"+policybundle.FileName] = manifest
	print := sha256.Sum256(manifest)
	return print[:]
}

func fileUnder(t *testing.T, authorities [][]byte, signer orgca.Signer, export []byte, at time.Time) []byte {
	t.Helper()
	raw, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: authorities, ExportManifest: export}, signer, at)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const testLogo = "data:image/png;base64,iVBORw0KGgo="

// A new organization file imported in Administration on a computer without
// an MDM, no longer new (ARCHITECTURE.md 6.0, « Autorités »): taken with
// the export beside it when signed under a CA of the file kept and not
// older, its configuration of the organization applied, what changed said;
// a CA changed in two files; anything else refused, nothing changed.
func TestImportOrganizationFile(t *testing.T) {
	org := orgcatest.New()
	agent := t.TempDir()
	dir := keptOrganizationDir(agent)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tr := keptTransfer(t, agent)
	ctx, now := context.Background(), time.Now()
	keptFile(t, dir, &enrollmentv1.Organization{ExportManifest: writeKeptExport(t, dir, "Orga", 0, "")}, org, now.Add(-2*time.Hour))
	if applied, err := applyKeptOrganization(ctx, dir, tr, true, now); !applied || err != nil || tr.store.Organization().Name != "Orga" {
		t.Fatal("kept file", applied, err)
	}
	key := fakeKey{}
	const path = "sdb1/orga/" + orgfile.Name
	at := &agentv1.UsbFile{BusId: "1-2", Path: path}
	imp := func(raw []byte) ([]string, error) {
		return importOrganizationFile(ctx, dir, raw, key, at, tr, false, now)
	}
	refused := func(name string, raw []byte, want error) {
		t.Helper()
		before, _ := os.ReadFile(filepath.Join(dir, orgfile.Name))
		name0 := tr.store.Organization()
		if _, err := imp(raw); !errors.Is(err, want) {
			t.Fatalf("%s: %v", name, err)
		}
		if after, _ := os.ReadFile(filepath.Join(dir, orgfile.Name)); string(after) != string(before) || tr.store.Organization().Name != name0.Name || tr.store.Organization().Logo != name0.Logo {
			t.Fatalf("%s: the computer changed", name)
		}
	}

	// The same CA, the logo changed.
	withLogo := keyOrganizationExport(t, key, path, policy.Organization{Name: "Orga", Logo: testLogo})
	raw := fileUnder(t, org.Authorities(), org.Signer, withLogo, now.Add(-90*time.Minute))
	changes, err := imp(raw)
	if err != nil || !slices.Equal(changes, []string{changedFile, changedLogo}) {
		t.Fatal("logo changed:", changes, err)
	}
	if tr.store.Organization().Logo != testLogo {
		t.Fatal("logo not applied")
	}
	if _, err := os.Stat(filepath.Join(dir, updatePendingName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("record of the update left", err)
	}
	if changes, err := imp(raw); err != nil || !slices.Equal(changes, []string{changedSame}) {
		t.Fatal("same file again:", changes, err)
	}
	// A key replaced under the same CA.
	replaced := fileUnder(t, org.Authorities(), org.NewSigner(), withLogo, now.Add(-80*time.Minute))
	if changes, err := imp(replaced); err != nil || !slices.Equal(changes, []string{changedFile}) {
		t.Fatal("key replaced:", changes, err)
	}
	refused("older", fileUnder(t, org.Authorities(), org.Signer, withLogo, now.Add(-85*time.Minute)), orgfile.ErrOlder)
	stranger := orgcatest.New()
	refused("unknown CA", fileUnder(t, stranger.Authorities(), stranger.Signer, withLogo, now), orgfile.ErrOtherOrganization)
	// A file that names the CA kept beside its own, signed under its own.
	refused("CA kept named, signed under another", fileUnder(t, append(org.Authorities(), stranger.Authorities()...), stranger.Signer, withLogo, now), orgfile.ErrOtherOrganization)

	// A CA changed in two files, the second refused before the first.
	next := orgcatest.New()
	refused("second file first", fileUnder(t, next.Authorities(), next.Signer, withLogo, now.Add(-60*time.Minute)), orgfile.ErrOtherOrganization)
	if changes, err := imp(fileUnder(t, append(org.Authorities(), next.Authorities()...), org.Signer, withLogo, now.Add(-70*time.Minute))); err != nil || !slices.Contains(changes, changedAuthorities) {
		t.Fatal("first file:", changes, err)
	}
	renamed := keyOrganizationExport(t, key, path, policy.Organization{Name: "Orga 2", Logo: testLogo})
	if changes, err := imp(fileUnder(t, next.Authorities(), next.Signer, renamed, now.Add(-60*time.Minute))); err != nil || !slices.Equal(changes, []string{changedFile, changedAuthorities, changedName}) {
		t.Fatal("second file:", changes, err)
	}
	// The former CA no longer known.
	refused("former CA", fileUnder(t, org.Authorities(), org.Signer, withLogo, now), orgfile.ErrOtherOrganization)
	// Without the export beside it on the key.
	other := sha256.Sum256([]byte("another export"))
	refused("export missing", fileUnder(t, next.Authorities(), next.Signer, other[:], now), errNoExport)
}

// A cut while a file imported in Administration takes the place of the
// kept one: after the file, the next start applies its configuration of
// the organization; before it, nothing changes.
func TestImportOrganizationFileCut(t *testing.T) {
	org := orgcatest.New()
	agent := t.TempDir()
	dir := keptOrganizationDir(agent)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tr := keptTransfer(t, agent)
	ctx, now := context.Background(), time.Now()
	keptFile(t, dir, &enrollmentv1.Organization{ExportManifest: writeKeptExport(t, dir, "Orga", 0, "")}, org, now.Add(-2*time.Hour))
	if _, err := applyKeptOrganization(ctx, dir, tr, true, now); err != nil {
		t.Fatal(err)
	}
	key := fakeKey{}
	const path = "sdb1/orga/" + orgfile.Name
	at := &agentv1.UsbFile{BusId: "1-2", Path: path}
	print := keyOrganizationExport(t, key, path, policy.Organization{Name: "Orga 2"})
	raw := fileUnder(t, org.Authorities(), org.Signer, print, now.Add(-time.Hour))
	file, err := orgfile.Accept(raw, now)
	if err != nil {
		t.Fatal(err)
	}
	// Cut before the file is replaced: the record of another file goes,
	// nothing applied.
	if err := tr.bringExport(ctx, dir, key, at, print); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(filepath.Join(dir, updatePendingName), []byte(hexOf(file.Fingerprint[:])+"\n")); err != nil {
		t.Fatal(err)
	}
	if applied, err := applyKeptOrganization(ctx, dir, tr, false, now); applied || err != nil || tr.store.Organization().Name != "Orga" {
		t.Fatal("applied before the file was replaced", applied, err)
	}
	if _, err := os.Stat(filepath.Join(dir, updatePendingName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("record left", err)
	}
	// Cut after the file is replaced: the next start ends it, once.
	if err := writeAtomic(filepath.Join(dir, updatePendingName), []byte(hexOf(file.Fingerprint[:])+"\n")); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(filepath.Join(dir, orgfile.Name), raw); err != nil {
		t.Fatal(err)
	}
	if applied, err := applyKeptOrganization(ctx, dir, tr, false, now); !applied || err != nil || tr.store.Organization().Name != "Orga 2" {
		t.Fatal("not ended at the next start", applied, err, tr.store.Organization().Name)
	}
	if applied, err := applyKeptOrganization(ctx, dir, tr, false, now); applied || err != nil {
		t.Fatal("applied twice", applied, err)
	}
}

// The import forbidden on this computer does not hold a file signed under a
// CA it knows, and the keys its organization revoked stay so; an export
// that does not apply leaves the organization there, never an empty one.
func TestImportOrganizationFileInPlace(t *testing.T) {
	org := orgcatest.New()
	agent := t.TempDir()
	dir := keptOrganizationDir(agent)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tr := keptTransfer(t, agent)
	ctx, now := context.Background(), time.Now()
	keptFile(t, dir, &enrollmentv1.Organization{ExportManifest: writeKeptExport(t, dir, "Orga", 0, "")}, org, now.Add(-2*time.Hour))
	if _, err := applyKeptOrganization(ctx, dir, tr, true, now); err != nil {
		t.Fatal(err)
	}
	revoked := []string{strings.Repeat("ab", 32)}
	if _, err := tr.store.SetOrganization(policy.Organization{Name: "Orga", Logo: testLogo, RevokedKeys: revoked}); err != nil {
		t.Fatal(err)
	}
	forbidden := tr.store.Computer()
	forbidden.Import = &policy.Setting[bool]{Imposed: true}
	if _, err := tr.store.ImportComputer(forbidden); err != nil {
		t.Fatal(err)
	}
	key := fakeKey{}
	const path = "sdb1/orga/" + orgfile.Name
	at := &agentv1.UsbFile{BusId: "1-2", Path: path}
	raw := fileUnder(t, org.Authorities(), org.Signer, keyOrganizationExport(t, key, path, policy.Organization{Name: "Orga 2"}), now.Add(-time.Hour))

	// Its configuration cannot be written: not applied, the organization
	// there kept whole.
	blocked := filepath.Join(agent, "policy", "organization.json")
	saved, err := os.ReadFile(blocked)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(blocked, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := importOrganizationFile(ctx, dir, raw, key, at, tr, false, now); err == nil {
		t.Fatal("applied over a file that does not write")
	}
	if o := tr.store.Organization(); o.Name != "Orga" || o.Logo != testLogo || !slices.Equal(o.RevokedKeys, revoked) {
		t.Fatal("organization lost by a failure:", o)
	}
	if err := os.RemoveAll(blocked); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blocked, saved, 0o600); err != nil {
		t.Fatal(err)
	}

	// The next start ends it.
	if applied, err := applyKeptOrganization(ctx, dir, tr, false, now); !applied || err != nil {
		t.Fatal("not ended at the next start:", applied, err)
	}
	if o := tr.store.Organization(); o.Name != "Orga 2" || o.Logo != "" || !slices.Equal(o.RevokedKeys, revoked) {
		t.Fatal("organization of the file:", o)
	}
	if tr.store.Computer().ImportAllowed() {
		t.Fatal("import allowed by the file")
	}
	// Another export stays refused.
	if _, _, _, _, err := tr.importArchive(ctx, &agentv1.Request{UsbFile: at}); !errors.Is(err, errImportForbidden) {
		t.Fatal("import of a folder:", err)
	}
}

// The import is reserved: refused with the administrator mode closed,
// before anything is read; with an MDM, its file comes with its documents.
func TestImportOrganizationFileReserved(t *testing.T) {
	a, err := admin.Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeCode("", "une phrase assez longue", false); err != nil {
		t.Fatal(err)
	}
	a.Lock()
	reached := false
	call := withAdmin(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		reached = reached || r.Action == agentv1.Action_ACTION_IMPORT_ORGANIZATION_FILE
		return &agentv1.Response{}
	}, a)
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_IMPORT_ORGANIZATION_FILE, UsbFile: &agentv1.UsbFile{BusId: "1-2", Path: "sdb1/" + orgfile.Name}})
	if r.Error != errReserved.Error() {
		t.Fatalf("without the administrator code: %q", r.Error)
	}
	if reached {
		t.Fatal("imported without the administrator code")
	}

	tr, store := computer(t, nil)
	installTestMDM(t, store, tr.people.Default())
	if _, err := importOrganizationFile(context.Background(), t.TempDir(), signedFile(t, testOrg, nil, time.Now()), nil, nil, tr, false, time.Now()); !errors.Is(err, errFileFromMDM) {
		t.Fatal("imported under an MDM:", err)
	}
}

func mdmFile(t *testing.T, org *orgcatest.Org, signer orgca.Signer, at time.Time) []byte {
	t.Helper()
	public, key, err := ed25519.GenerateKey(nil)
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
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: at.AddDate(0, 0, -1), NotAfter: at.AddDate(0, 1, 0),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: org.Authorities(), Mdm: &enrollmentv1.Mdm{
		Origin: "https://mdm.example.org", EncryptionKey: encryption.PublicKey().Bytes(), ExchangeKey: exchange.PublicKey().Bytes(), TlsAuthorityDer: der,
	}}, signer, at)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The organization file that comes with the documents of the MDM: never
// older than the one of the enrollment, kept outside the store; taken
// otherwise, kept with the documents.
func TestReceiveMDMFile(t *testing.T) {
	tr, store := computer(t, nil)
	installTestMDM(t, store, tr.people.Default())
	dir := t.TempDir()
	now := time.Now()
	if err := os.WriteFile(filepath.Join(dir, orgfile.Name), mdmFile(t, testOrg, testOrg.Signer, now.Add(-time.Hour)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := receiveMDM(store, dir, policystore.MDMReceived{File: mdmFile(t, testOrg, testOrg.Signer, now.Add(-2*time.Hour)), Now: now}); !errors.Is(err, orgfile.ErrOlder) {
		t.Fatal("older than the file of the enrollment:", err)
	}
	newer := mdmFile(t, testOrg, testOrg.NewSigner(), now)
	if changed, err := receiveMDM(store, dir, policystore.MDMReceived{File: newer, Now: now}); err != nil || !changed || !bytes.Equal(store.MDMFile(), newer) {
		t.Fatal("newer file:", changed, err)
	}
}
