package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/policystore"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

// The organization file names the manifest of an export as the agent
// writes it.
func TestOrganizationFileExportNames(t *testing.T) {
	if orgfile.ExportManifest != policybundle.FileName || orgfile.MaxExportManifest != policybundle.MaxFile {
		t.Fatal(orgfile.ExportManifest, orgfile.MaxExportManifest)
	}
}

// writeKeptExport writes in dir the export folder of the organization name, its
// computer forbidding the export, with people, protected by password if
// any; the print of its manifest.
func writeKeptExport(t *testing.T, dir, name string, people int, password string) []byte {
	t.Helper()
	a := policybundle.Archive{Purpose: "restore", Organization: &policy.Organization{Name: name},
		Computer: &policy.Computer{Export: &policy.Setting[bool]{Value: false, Imposed: true}, PublicName: &policy.Setting[string]{Value: "Poste 1"}}}
	for i := range people {
		a.People = append(a.People, policybundle.Person{Key: "p" + string(rune('a'+i)), Name: "Lucie"})
	}
	manifest, _, err := policybundle.SealArchive(a, password, false)
	if err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(dir, installmedia.OrganizationExportDir)
	if err := os.RemoveAll(export); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(export, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(export, policybundle.FileName), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	print := sha256.Sum256(manifest)
	return print[:]
}

func keptFile(t *testing.T, dir string, org *enrollmentv1.Organization, key ed25519.PrivateKey, at time.Time) {
	t.Helper()
	org.SigningKey = key.Public().(ed25519.PublicKey)
	raw, err := orgfile.Sign(org, key, nil, at)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, orgfile.Name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func keptTransfer(t *testing.T, agent string) *policyTransfer {
	t.Helper()
	policies, err := policystore.Open(filepath.Join(agent, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	return &policyTransfer{store: policies, now: time.Now}
}

func TestApplyKeptOrganization(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	agent := t.TempDir()
	dir := keptOrganizationDir(agent)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	transfer := keptTransfer(t, agent)
	policies := transfer.store
	ctx, now := context.Background(), time.Now()
	apply := func() (bool, error) { return applyKeptOrganization(ctx, dir, transfer, true, now) }

	// No file: nothing.
	if applied, err := apply(); applied || err != nil {
		t.Fatal(applied, err)
	}
	print := writeKeptExport(t, dir, "Orga", 2, "")
	keptFile(t, dir, &enrollmentv1.Organization{ExportManifest: print}, key, now.Add(-time.Hour))

	// A computer someone came to: nothing.
	if applied, err := applyKeptOrganization(ctx, dir, transfer, false, now); applied || err != nil || policies.Organization().Name != "" {
		t.Fatal(applied, err)
	}
	// Interrupted after the organization was set: done again, whole.
	if _, err := policies.ImportOrganization(policy.Organization{Name: "Orga"}); err != nil {
		t.Fatal(err)
	}
	if applied, err := apply(); !applied || err != nil {
		t.Fatal(applied, err)
	}
	c := policies.Computer()
	if policies.Organization().Name != "Orga" || c.Export == nil || c.Export.Value || !c.Export.Imposed {
		t.Fatal(policies.Organization(), c)
	}
	// Neither the name of the computer: a file serves many.
	if c.PublicName != nil {
		t.Fatal("name of the computer taken from the export", c.PublicName)
	}
	// Once per file: not again over what came after.
	if applied, err := apply(); applied || err != nil {
		t.Fatal(applied, err)
	}
	// A file that replaces it with another organization: its own, the
	// former taken back first.
	print = writeKeptExport(t, dir, "Orga 2", 0, "")
	keptFile(t, dir, &enrollmentv1.Organization{ExportManifest: print}, key, now.Add(-30*time.Minute))
	if applied, err := apply(); !applied || err != nil || policies.Organization().Name != "Orga 2" {
		t.Fatal(applied, err, policies.Organization())
	}
	// Without an export, the defaults.
	keptFile(t, dir, &enrollmentv1.Organization{}, key, now.Add(-20*time.Minute))
	if applied, err := apply(); !applied || err != nil {
		t.Fatal(applied, err)
	}
	if policies.Organization().Name != "" || policies.Computer().Export != nil {
		t.Fatal(policies.Organization(), policies.Computer())
	}
	// Another folder than the one the file designates, a protected one, or
	// none: refused, nothing changed.
	designated := writeKeptExport(t, dir, "Orga 3", 0, "")
	keptFile(t, dir, &enrollmentv1.Organization{ExportManifest: designated}, key, now.Add(-10*time.Minute))
	writeKeptExport(t, dir, "Autre", 0, "")
	if _, err := apply(); !errors.Is(err, errOtherExport) || policies.Organization().Name != "" {
		t.Fatal(err, policies.Organization())
	}
	protected := writeKeptExport(t, dir, "Orga 3", 0, "mot de passe long")
	keptFile(t, dir, &enrollmentv1.Organization{ExportManifest: protected}, key, now.Add(-9*time.Minute))
	if _, err := apply(); err == nil || policies.Organization().Name != "" {
		t.Fatal(err, policies.Organization())
	}
	if err := os.RemoveAll(filepath.Join(dir, installmedia.OrganizationExportDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := apply(); !errors.Is(err, errOtherExport) {
		t.Fatal(err)
	}
	if len(transfer.previews) != 0 {
		t.Fatal("readings left", transfer.previews)
	}
	// Readable by others, or altered: refused, nothing changed.
	if err := os.Chmod(filepath.Join(dir, orgfile.Name), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := apply(); err == nil {
		t.Fatal("file readable by others read")
	}
	if err := os.WriteFile(filepath.Join(dir, orgfile.Name), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := apply(); err == nil {
		t.Fatal("altered file read")
	}
}

func TestUseOrganizationFile(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	agent := t.TempDir()
	dir := keptOrganizationDir(agent)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	transfer := keptTransfer(t, agent)
	policies := transfer.store
	ctx := context.Background()
	print := writeKeptExport(t, dir, "A", 0, "")
	sign := func(k ed25519.PrivateKey, export []byte, at time.Time) []byte {
		org := &enrollmentv1.Organization{SigningKey: k.Public().(ed25519.PublicKey), ExportManifest: export}
		raw, err := orgfile.Sign(org, k, nil, at)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	now := time.Now()
	// Without a kept file: the first one brought is taken.
	if _, err := useOrganizationFile(ctx, dir, sign(key, print, now.Add(-time.Hour)), transfer, true, now); err != nil || policies.Organization().Name != "A" {
		t.Fatal(err, policies.Organization())
	}
	// Then only one that continues it, whose export is here.
	path := filepath.Join(dir, orgfile.Name)
	kept, _ := os.ReadFile(path)
	elsewhere := sha256.Sum256([]byte("another export"))
	for name, raw := range map[string][]byte{
		"other key":      sign(other, nil, now),
		"older":          sign(key, nil, now.Add(-2*time.Hour)),
		"altered":        []byte("x"),
		"another export": sign(key, elsewhere[:], now),
	} {
		if _, err := useOrganizationFile(ctx, dir, raw, transfer, true, now); err == nil || policies.Organization().Name != "A" {
			t.Fatalf("%s: %v %v", name, err, policies.Organization())
		}
		if b, _ := os.ReadFile(path); !bytes.Equal(b, kept) {
			t.Fatalf("%s: the kept file changed", name)
		}
	}
	if _, err := useOrganizationFile(ctx, dir, sign(key, nil, now), transfer, false, now); err == nil {
		t.Fatal("taken once someone came")
	}
	if _, err := useOrganizationFile(ctx, dir, sign(key, nil, now), transfer, true, now); err != nil || policies.Organization().Name != "" {
		t.Fatal(err, policies.Organization())
	}
	damaged := []byte("damaged organization file")
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := useOrganizationFile(ctx, dir, sign(key, print, now), transfer, true, now); err == nil {
		t.Fatal("replaced a file whose signing key could not be verified")
	}
	if kept, err := os.ReadFile(path); err != nil || !bytes.Equal(kept, damaged) || policies.Organization().Name != "" {
		t.Fatalf("refusal changed the file or settings: %q, %v, %v", kept, err, policies.Organization())
	}
}

// writePeopleExport writes in dir the export folder of the organization
// Orga with people; the print of its manifest.
func writePeopleExport(t *testing.T, dir string, people ...policybundle.Person) []byte {
	t.Helper()
	manifest, _, err := policybundle.SealArchive(policybundle.Archive{Purpose: "restore", Organization: &policy.Organization{Name: "Orga"}, People: people}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(dir, installmedia.OrganizationExportDir)
	if err := os.RemoveAll(export); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(export, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(export, policybundle.FileName), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	print := sha256.Sum256(manifest)
	return print[:]
}

func TestApplyKeptPeople(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	tr, store := computer(t, nil)
	agent := t.TempDir()
	dir := keptOrganizationDir(agent)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var err error
	if tr.pending, err = openPendingImports(filepath.Join(agent, "imports"), os.Getuid(), nil); err != nil {
		t.Fatal(err)
	}
	// An administrator code asked: the people of the file are let in
	// without it.
	if tr.admitted, err = openAdmissions(filepath.Join(agent, "admissions.json"), tr.person, func() bool { return true }, func(string) error { return errAdmissionWrong }); err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), time.Now()
	first := tr.people.Default()
	apply := func(at time.Time, people ...policybundle.Person) {
		t.Helper()
		org := &enrollmentv1.Organization{}
		if people != nil {
			org.ExportManifest = writePeopleExport(t, dir, people...)
		}
		keptFile(t, dir, org, key, at)
		if applied, err := applyKeptOrganization(ctx, dir, tr, tr.people.New(), now); !applied || err != nil {
			t.Fatal(applied, err)
		}
		if changed, err := applyKeptPeople(ctx, dir, tr, now); !changed || err != nil {
			t.Fatal(changed, err)
		}
	}
	names := func() map[string]string {
		m := map[string]string{}
		for _, p := range tr.people.List() {
			m[p.Name] = p.Id
		}
		return m
	}
	lucie := policybundle.Person{Key: "lucie", Name: "Lucie", Policy: policy.Policy{ScreenReader: &policy.Setting[bool]{Value: true}}}
	paul := policybundle.Person{Key: "paul", Name: "Paul", Catalogs: &catalogtrust.File{Version: catalogtrust.Version}}
	apply(now.Add(-time.Hour), lucie, paul)
	got := names()
	if len(got) != 2 || got["Lucie"] == "" || got["Paul"] == "" || tr.people.Default() != "" || !tr.people.WasRemoved(first) || tr.people.Current() != "" {
		t.Fatalf("people of the file: %v, current %q", got, tr.people.Current())
	}
	if !tr.people.New() {
		t.Fatal("the people of the file ended the new computer")
	}
	if p, _ := store.Get(got["Lucie"]); p.ScreenReader == nil || !p.ScreenReader.Value {
		t.Fatal("policy not taken", p)
	}
	for _, id := range got {
		if !tr.admitted.isAdmitted(id) {
			t.Fatal("not let in without code")
		}
	}
	// Paul's data waits, sealed by a code osixia-atoll-agent keeps and
	// opens for him: he starts without it.
	if !tr.pending.Exists(got["Paul"]) || tr.pending.Exists(got["Lucie"]) || !tr.pending.NeedsCode(got["Paul"]) {
		t.Fatal("data of Paul not waiting")
	}
	if err := openKeptPeople(dir, tr); err != nil || tr.pending.NeedsCode(got["Paul"]) {
		t.Fatal("data of Paul not opened", err)
	}
	if info, err := os.Stat(filepath.Join(dir, keptCodesName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("codes not kept for root alone", err)
	}
	// Once per file; interrupted, it goes on without making them twice.
	if changed, err := applyKeptPeople(ctx, dir, tr, now); changed || err != nil {
		t.Fatal(changed, err)
	}
	if err := os.Remove(filepath.Join(dir, peopleAppliedName)); err != nil {
		t.Fatal(err)
	}
	if changed, err := applyKeptPeople(ctx, dir, tr, now); !changed || err != nil || len(names()) != 2 {
		t.Fatal(changed, err, names())
	}
	// A file that replaces it, before any started: its people instead.
	apply(now.Add(-30*time.Minute), policybundle.Person{Key: "marie", Name: "Marie"})
	got = names()
	if len(got) != 1 || got["Marie"] == "" || !tr.people.New() {
		t.Fatalf("people replaced: %v", got)
	}
	// The code of Paul, gone, is forgotten.
	if err := openKeptPeople(dir, tr); err != nil {
		t.Fatal(err)
	}
	if codes, _ := (keptCodes{path: filepath.Join(dir, keptCodesName)}).read(); len(codes) != 0 {
		t.Fatal("code of a person gone kept", codes)
	}
	// Without people: the unnamed person again.
	apply(now.Add(-20 * time.Minute))
	if got := names(); len(got) != 1 || got[""] == "" || !tr.people.New() {
		t.Fatalf("unnamed person not back: %v", got)
	}
	// Once someone started, nothing more; nor in an added session.
	apply(now.Add(-10*time.Minute), lucie)
	started := names()["Lucie"]
	tr.people.mu.Lock()
	tr.people.find(started).Start = &startChoice{Welcomed: true}
	tr.people.mu.Unlock()
	if tr.people.New() {
		t.Fatal("still new once someone started")
	}
	keptFile(t, dir, &enrollmentv1.Organization{ExportManifest: writePeopleExport(t, dir, paul)}, key, now.Add(-5*time.Minute))
	if changed, err := applyKeptPeople(ctx, dir, tr, now); changed || err != nil || len(names()) != 1 {
		t.Fatal(changed, err)
	}
	tr.iso = false
	if changed, err := applyKeptPeople(ctx, dir, tr, now); changed || err != nil {
		t.Fatal(changed, err)
	}
}

// The initial administrator code of the file protects the computer from
// its first start; a file that replaces it without one, before any use,
// takes it back; a code set stays.
func TestKeptAdministratorCode(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	agent := t.TempDir()
	dir := keptOrganizationDir(agent)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tr := keptTransfer(t, agent)
	var err error
	if tr.admin, err = admin.Open(filepath.Join(agent, "admin.json")); err != nil {
		t.Fatal(err)
	}
	code := "le code initial de l’organisation"
	print, err := orgfile.AdministratorCodePrint(code)
	if err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), time.Now()
	keptFile(t, dir, &enrollmentv1.Organization{AdministratorCode: print}, key, now.Add(-time.Hour))
	if _, err := applyKeptOrganization(ctx, dir, tr, true, now); err != nil || !tr.admin.State().Protected || tr.admin.Allowed() {
		t.Fatal("not protected by the initial code", err)
	}
	keptFile(t, dir, &enrollmentv1.Organization{}, key, now.Add(-30*time.Minute))
	if _, err := applyKeptOrganization(ctx, dir, tr, true, now); err != nil || tr.admin.State().Protected {
		t.Fatal("initial code of the file before kept", err)
	}
	keptFile(t, dir, &enrollmentv1.Organization{AdministratorCode: print}, key, now.Add(-20*time.Minute))
	if _, err := applyKeptOrganization(ctx, dir, tr, true, now); err != nil {
		t.Fatal(err)
	}
	if err := tr.admin.Unlock(code); err != nil || !tr.admin.Allowed() {
		t.Fatal("initial code not recognised", err)
	}
	keptFile(t, dir, &enrollmentv1.Organization{}, key, now.Add(-10*time.Minute))
	if _, err := applyKeptOrganization(ctx, dir, tr, true, now); err != nil || !tr.admin.State().Protected {
		t.Fatal("a code set taken back", err)
	}
}
