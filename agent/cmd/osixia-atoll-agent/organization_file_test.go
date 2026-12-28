package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/transferfiles"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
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

func keptFile(t *testing.T, dir string, org *enrollmentv1.Organization, key *orgcatest.Org, at time.Time) {
	t.Helper()
	org.Authorities = key.Authorities()
	raw, err := orgfile.Sign(org, key.Signer, at)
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
	key := orgcatest.New()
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

func TestOrganizationFileRefusedAfterEnrollmentBeforeFirstPerson(t *testing.T) {
	tr, store := computer(t, nil)
	dir := t.TempDir()
	ctx, now := t.Context(), time.Now()
	before := signedFile(t, testOrg, nil, now.Add(-time.Hour))
	path := filepath.Join(dir, orgfile.Name)
	if err := os.WriteFile(path, before, 0o600); err != nil {
		t.Fatal(err)
	}
	installTestMDM(t, store, tr.people.Default())
	if !tr.people.New() {
		t.Fatal("expected a computer where nobody has started")
	}
	next := signedFile(t, testOrg, nil, now)
	if err := useOrganizationFile(ctx, dir, next, nil, nil, tr, true, now); !errors.Is(err, errNotNew) {
		t.Fatalf("replacement after enrollment: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, before) {
		t.Fatalf("kept file changed: %v", err)
	}
	if applied, err := applyKeptOrganization(ctx, dir, tr, true, now); applied || err != nil {
		t.Fatalf("kept file after enrollment: %v %v", applied, err)
	}
	if err := os.WriteFile(filepath.Join(dir, orgfile.Name), []byte("invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if applied, err := applyKeptPeople(ctx, dir, tr, now); applied || err != nil {
		t.Fatalf("people of a stale file after enrollment: %v %v", applied, err)
	}
}

func TestUseOrganizationFile(t *testing.T) {
	key, other := orgcatest.New(), orgcatest.New()
	agent := t.TempDir()
	dir := keptOrganizationDir(agent)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	transfer := keptTransfer(t, agent)
	policies := transfer.store
	ctx := context.Background()
	print := writeKeptExport(t, dir, "A", 0, "")
	sign := func(k *orgcatest.Org, export []byte, at time.Time) []byte {
		org := &enrollmentv1.Organization{Authorities: k.Authorities(), ExportManifest: export}
		raw, err := orgfile.Sign(org, k.Signer, at)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	now := time.Now()
	// Without a kept file: the first one brought is taken.
	if err := useOrganizationFile(ctx, dir, sign(key, print, now.Add(-time.Hour)), nil, nil, transfer, true, now); err != nil || policies.Organization().Name != "A" {
		t.Fatal(err, policies.Organization())
	}
	// Then only one that continues it, whose export is here.
	path := filepath.Join(dir, orgfile.Name)
	kept, _ := os.ReadFile(path)
	elsewhere := sha256.Sum256([]byte("another export"))
	for name, raw := range map[string][]byte{
		"other CA": sign(other, nil, now),
		// Naming the CA of the kept file, signed by a key of another.
		"claims the CA": func() []byte {
			raw, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: [][]byte{other.Authority.Certificate, key.Authority.Certificate}}, other.Signer, now)
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}(),
		"older":          sign(key, nil, now.Add(-2*time.Hour)),
		"altered":        []byte("x"),
		"another export": sign(key, elsewhere[:], now),
	} {
		if err := useOrganizationFile(ctx, dir, raw, nil, nil, transfer, true, now); err == nil || policies.Organization().Name != "A" {
			t.Fatalf("%s: %v %v", name, err, policies.Organization())
		}
		if b, _ := os.ReadFile(path); !bytes.Equal(b, kept) {
			t.Fatalf("%s: the kept file changed", name)
		}
	}
	if err := useOrganizationFile(ctx, dir, sign(key, nil, now), nil, nil, transfer, false, now); err == nil {
		t.Fatal("taken once someone came")
	}
	if err := useOrganizationFile(ctx, dir, sign(key, nil, now), nil, nil, transfer, true, now); err != nil || policies.Organization().Name != "" {
		t.Fatal(err, policies.Organization())
	}
	damaged := []byte("damaged organization file")
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := useOrganizationFile(ctx, dir, sign(key, print, now), nil, nil, transfer, true, now); err == nil {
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
	key := orgcatest.New()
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
	key := orgcatest.New()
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

// fileComputer is a new computer of our ISO, its imports ready, and the
// folder of its kept organization file.
func fileComputer(t *testing.T) (*policyTransfer, *policystore.Store, string) {
	t.Helper()
	tr, store := computer(t, nil)
	agent := t.TempDir()
	dir := keptOrganizationDir(agent)
	var err error
	if tr.pending, err = openPendingImports(filepath.Join(agent, "imports"), os.Getuid(), nil); err != nil {
		t.Fatal(err)
	}
	if tr.admitted, err = openAdmissions(filepath.Join(agent, "admissions.json"), tr.person, func() bool { return false }, func(string) error { return errAdmissionWrong }); err != nil {
		t.Fatal(err)
	}
	return tr, store, dir
}

func signedFile(t *testing.T, key *orgcatest.Org, export []byte, at time.Time) []byte {
	t.Helper()
	raw, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: key.Authorities(), ExportManifest: export}, key.Signer, at)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func peopleNames(p *persons) map[string]string {
	m := map[string]string{}
	for _, e := range p.List() {
		m[e.Name] = e.Id
	}
	return m
}

// A file taken at the welcome screen sets its people at once, in place of
// the unnamed person, without a start again; refused once a person is
// chosen; interrupted, the next start ends it.
func TestUseOrganizationFilePeople(t *testing.T) {
	key := orgcatest.New()
	tr, store, dir := fileComputer(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), time.Now()
	first := tr.people.Default()
	if tr.people.Current() != first {
		t.Fatal("the only person is not that of the start")
	}
	use := func(raw []byte) error { return useOrganizationFile(ctx, dir, raw, nil, nil, tr, tr.people.New(), now) }
	lucie := policybundle.Person{Key: "lucie", Name: "Lucie", Policy: policy.Policy{ScreenReader: &policy.Setting[bool]{Value: true}}}
	paul := policybundle.Person{Key: "paul", Name: "Paul", Catalogs: &catalogtrust.File{Version: catalogtrust.Version}}
	if err := use(signedFile(t, key, writePeopleExport(t, dir, lucie, paul), now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	got := peopleNames(tr.people)
	if len(got) != 2 || got["Lucie"] == "" || got["Paul"] == "" || !tr.people.WasRemoved(first) || tr.people.Current() != "" || !tr.people.New() {
		t.Fatalf("people of the file: %v, current %q", got, tr.people.Current())
	}
	if p, _ := store.Get(got["Lucie"]); p.ScreenReader == nil || !p.ScreenReader.Value {
		t.Fatal("policy not taken", p)
	}
	// The data of Paul waiting, opened for him at once.
	if !tr.pending.Exists(got["Paul"]) || tr.pending.NeedsCode(got["Paul"]) {
		t.Fatal("data of Paul not opened")
	}
	// No one chosen yet: another file replaces them; one person left is
	// that of the start, as at a start.
	if err := use(signedFile(t, key, writePeopleExport(t, dir, policybundle.Person{Key: "marie", Name: "Marie"}), now.Add(-50*time.Minute))); err != nil {
		t.Fatal(err)
	}
	got = peopleNames(tr.people)
	if len(got) != 1 || got["Marie"] == "" || tr.people.Current() != got["Marie"] {
		t.Fatalf("people replaced: %v, current %q", got, tr.people.Current())
	}
	// Two people, one chosen on « Qui êtes-vous ? »: refused, nothing
	// changed; no one chosen while a file changes them.
	if err := use(signedFile(t, key, writePeopleExport(t, dir, lucie, paul), now.Add(-40*time.Minute))); err != nil {
		t.Fatal(err)
	}
	got = peopleNames(tr.people)
	if err := tr.people.Choose(got["Lucie"]); err != nil {
		t.Fatal(err)
	}
	kept, _ := os.ReadFile(filepath.Join(dir, orgfile.Name))
	if err := use(signedFile(t, key, writePeopleExport(t, dir, policybundle.Person{Key: "marie", Name: "Marie"}), now.Add(-30*time.Minute))); !errors.Is(err, errNotNew) {
		t.Fatal("taken once a person is chosen", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, orgfile.Name)); !bytes.Equal(b, kept) || len(peopleNames(tr.people)) != 2 {
		t.Fatal("a refused file changed the computer")
	}

	// Interrupted while its people are made: the next start ends it.
	tr, _, dir = fileComputer(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pending := tr.pending
	tr.pending = nil
	if err := use(signedFile(t, key, writePeopleExport(t, dir, lucie, paul), now.Add(-time.Hour))); err == nil {
		t.Fatal("people made without their imports")
	}
	if _, err := os.Stat(filepath.Join(dir, peopleAppliedName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("people recorded applied", err)
	}
	tr.pending = pending
	if changed, err := applyKeptPeople(ctx, dir, tr, now); !changed || err != nil || len(peopleNames(tr.people)) != 2 {
		t.Fatal("not ended at the next start", changed, err, peopleNames(tr.people))
	}
}

// writeKeyExport writes on key, beside the organization file at, the export
// folder of the organization Orga, with its background and a person with a
// document; the print of its manifest.
func writeKeyExport(t *testing.T, key fakeKey, at string) []byte {
	t.Helper()
	background := []byte("le fond de l’organisation")
	bgPrint := sha256.Sum256(background)
	document := bytes.Repeat([]byte("lettre "), 1000)
	docPrint := sha256.Sum256(document)
	bg, doc := hexOf(bgPrint[:]), hexOf(docPrint[:])
	a := policybundle.Archive{Purpose: "restore", Organization: &policy.Organization{Name: "Orga", Background: policy.FileRef(bg)},
		People: []policybundle.Person{{Key: "lucie", Name: "Lucie", Settings: true, Files: []transferfiles.File{{Path: "Documents/lettre.txt", Print: doc, Size: int64(len(document))}}}}}
	manifest, bundle, err := policybundle.SealArchive(a, "", false)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := bundle.SealFile(bg, background)
	if err != nil {
		t.Fatal(err)
	}
	var stream bytes.Buffer
	if err := bundle.SealStream(doc, int64(len(document)), bytes.NewReader(document), &stream); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Dir(at) + "/" + installmedia.OrganizationExportDir + "/"
	key[folder+policybundle.FileName] = manifest
	key[folder+bg+policybundle.FileExt] = sealed
	key[folder+doc+".stream"] = stream.Bytes()
	print := sha256.Sum256(manifest)
	return print[:]
}

func hexOf(b []byte) string { return fmt.Sprintf("%x", b) }

// The export folder beside a file on its key: taken once its manifest is
// the one the file designates and each of its files is whole, in place of
// the kept one only then.
func TestUseOrganizationFileExportBeside(t *testing.T) {
	signer := orgcatest.New()
	tr, store, dir := fileComputer(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), time.Now()
	former := writeKeptExport(t, dir, "Ancienne", 0, "")
	const path = "sdb1/orga/" + orgfile.Name
	at := &agentv1.UsbFile{BusId: "1-2", Path: path}
	keptExport := func() []byte {
		b, _ := os.ReadFile(filepath.Join(dir, installmedia.OrganizationExportDir, policybundle.FileName))
		print := sha256.Sum256(b)
		return print[:]
	}
	refused := func(name string, key fakeKey, raw []byte) {
		t.Helper()
		if err := useOrganizationFile(ctx, dir, raw, key, at, tr, true, now); err == nil {
			t.Fatalf("%s: taken", name)
		}
		if _, err := os.Stat(filepath.Join(dir, orgfile.Name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: the file kept", name)
		}
		if !bytes.Equal(keptExport(), former) {
			t.Fatalf("%s: the kept export replaced", name)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 1 {
			t.Fatalf("%s: left %v", name, entries)
		}
	}
	key := fakeKey{}
	print := writeKeyExport(t, key, path)
	raw := signedFile(t, signer, print, now.Add(-time.Hour))
	// Another folder than the one the file designates.
	other := sha256.Sum256([]byte("another export"))
	refused("another folder", key, signedFile(t, signer, other[:], now.Add(-time.Hour)))
	// None beside it.
	refused("no folder", fakeKey{}, raw)
	// A file short, long or missing.
	for name, change := range map[string]func(k fakeKey, p string){
		"short":   func(k fakeKey, p string) { k[p] = k[p][:len(k[p])-1] },
		"long":    func(k fakeKey, p string) { k[p] = append(bytes.Clone(k[p]), 0) },
		"missing": func(k fakeKey, p string) { delete(k, p) },
	} {
		for p := range key {
			if !strings.HasSuffix(p, ".stream") && !strings.HasSuffix(p, policybundle.FileExt) {
				continue
			}
			altered := fakeKey{}
			for k, v := range key {
				altered[k] = v
			}
			change(altered, p)
			refused(name+" "+filepath.Ext(p), altered, raw)
		}
	}
	// Whole: taken, applied with its people, how far told while it is
	// copied, and no more once done.
	var seen []int
	if err := useOrganizationFile(ctx, dir, raw, watchedKey{key, &seen}, at, tr, true, now); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(seen, 0) || !slices.Contains(seen, 100) || organizationExport.get() != -1 {
		t.Fatal("progress of the copy", seen, organizationExport.get())
	}
	if !bytes.Equal(keptExport(), print) || store.Organization().Name != "Orga" {
		t.Fatal("export beside the file not taken", store.Organization())
	}
	if bg, ok := policy.FilePrint(store.Organization().Background); !ok {
		t.Fatal("background not taken")
	} else if _, err := store.File(bg); err != nil {
		t.Fatal("background not kept", err)
	}
	if id := peopleNames(tr.people)["Lucie"]; id == "" || !tr.pending.Exists(id) {
		t.Fatal("the data of Lucie not waiting", peopleNames(tr.people))
	}
	if entries, _ := os.ReadDir(dir); slicesContainsPrefix(entries, stagedExportPrefix) {
		t.Fatal("a copy left", entries)
	}
	// Kept now: the same file again needs no key.
	if err := useOrganizationFile(ctx, dir, raw, nil, nil, tr, true, now); err != nil {
		t.Fatal(err)
	}
}

// watchedKey notes how far the copy is told at each read.
type watchedKey struct {
	fakeKey
	seen *[]int
}

func (k watchedKey) ReadPart(bus, p string, offset uint64, length uint32) ([]byte, error) {
	*k.seen = append(*k.seen, organizationExport.get())
	return k.fakeKey.ReadPart(bus, p, offset, length)
}

// Every response tells how far the copy is while it goes on, a change of
// the state each time it moves, and nothing after.
func TestExportCopyInResponses(t *testing.T) {
	before := stateChanges.revision
	organizationExport.set(40)
	defer organizationExport.set(-1)
	if r := withExportCopy(&agentv1.Response{}); r.OrganizationExport.GetPercent() != 40 || stateChanges.revision == before {
		t.Fatal("progress not told", r.OrganizationExport)
	}
	organizationExport.set(-1)
	if r := withExportCopy(&agentv1.Response{}); r.OrganizationExport != nil {
		t.Fatal("progress told once ended")
	}
	if withExportCopy(nil) != nil {
		t.Fatal("a response made")
	}
}

func slicesContainsPrefix(entries []os.DirEntry, prefix string) bool {
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) {
			return true
		}
	}
	return false
}

// A copy interrupted is removed at the next start; the kept export put
// aside and not replaced, put back.
func TestCleanStagedExports(t *testing.T) {
	dir := t.TempDir()
	print := writeKeptExport(t, dir, "Orga", 0, "")
	if err := os.Rename(filepath.Join(dir, installmedia.OrganizationExportDir), filepath.Join(dir, stagedExportPrefix+"former")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, stagedExportPrefix+"123"), 0o700); err != nil {
		t.Fatal(err)
	}
	cleanStagedExports(dir)
	b, err := os.ReadFile(filepath.Join(dir, installmedia.OrganizationExportDir, policybundle.FileName))
	if sum := sha256.Sum256(b); err != nil || !bytes.Equal(sum[:], print) {
		t.Fatal("kept export not put back", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatal("copies left", entries)
	}
}

// No one is chosen while a file changes the people; none is taken once one
// is chosen.
func TestPersonsHoldForFile(t *testing.T) {
	p, err := openPersons(filepath.Join(t.TempDir(), "persons.json"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := p.Add("Paul")
	if err != nil {
		t.Fatal(err)
	}
	p.setCurrent("")
	release, err := p.holdForFile()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Choose(second); !errors.Is(err, errPeopleChange) {
		t.Fatal("chosen while the people change", err)
	}
	if _, err := p.holdForFile(); err == nil {
		t.Fatal("held twice")
	}
	release()
	if err := p.Choose(second); err != nil {
		t.Fatal(err)
	}
	if _, err := p.holdForFile(); !errors.Is(err, errNotNew) {
		t.Fatal("held once a person is chosen", err)
	}
}

// After a file taken at the welcome screen, the account served is that of
// the person of the start: that of a person gone let go, that of the only
// one left bound.
func TestAfterOrganizationFileAccount(t *testing.T) {
	accounts := map[string]servedAccount{"a": {uid: 60001, gid: 60001, name: "a"}, "b": {uid: 60002, gid: 60002, name: "b"}}
	var unbound, bound []int
	b := &accountBinding{
		lookup: func(id string) (servedAccount, error) {
			if a, ok := accounts[id]; ok {
				return a, nil
			}
			return servedAccount{}, errPersonUnknown
		},
		bind:   func(a servedAccount) error { bound = append(bound, a.uid); return nil },
		unbind: func(a servedAccount) { unbound = append(unbound, a.uid) },
	}
	if err := b.bindTo(accounts["a"]); err != nil {
		t.Fatal(err)
	}
	current, cleaned, chosen := "", 0, ""
	answer := ""
	call := b.afterOrganizationFile(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{Error: answer} },
		func() string { return current }, func(context.Context) error { cleaned++; return nil }, func(id string) { chosen = id })
	use := &agentv1.Request{Action: agentv1.Action_ACTION_USE_ORGANIZATION_FILE}
	// Refused: nothing.
	answer = "refusé"
	call(context.Background(), use)
	if len(unbound) != 0 || cleaned != 0 {
		t.Fatal("followed a refused file")
	}
	// Several people, none chosen: let go.
	answer = ""
	call(context.Background(), use)
	if _, ok := b.account.get(); ok || len(unbound) != 1 || unbound[0] != 60001 || cleaned != 1 || chosen != "" {
		t.Fatal(unbound, cleaned, chosen)
	}
	// One left, the person of the start: hers bound, she chosen.
	current = "b"
	call(context.Background(), use)
	if a, ok := b.account.get(); !ok || a.uid != 60002 || chosen != "b" || len(bound) != 2 {
		t.Fatal(a, chosen, bound)
	}
	// The same person still: nothing more.
	call(context.Background(), use)
	if len(unbound) != 1 || len(bound) != 2 {
		t.Fatal(unbound, bound)
	}
	// A new registry, but its directory sync failed. Release the old
	// account without cleaning its data or binding a new one.
	before := cleaned
	fail := b.afterOrganizationFile(func(context.Context, *agentv1.Request) *agentv1.Response {
		current = ""
		return &agentv1.Response{Error: errRegistrySync.Error()}
	}, func() string { return current }, func(context.Context) error { cleaned++; return nil }, nil)
	fail(t.Context(), use)
	if _, ok := b.account.get(); ok || len(unbound) != 2 || unbound[1] != 60002 || cleaned != before {
		t.Fatal(unbound, cleaned)
	}
}

// A file without an organization, that does not apply, leaves the one before
// in place, its trusted keys and catalogs with it; applied, it takes it back.
func TestKeptOrganizationStaysWhenExportFails(t *testing.T) {
	key := orgcatest.New()
	agent := t.TempDir()
	dir := keptOrganizationDir(agent)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	transfer := keptTransfer(t, agent)
	now := time.Now()
	if _, err := transfer.store.ImportOrganization(policy.Organization{Name: "Orga"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, appliedName), []byte("before\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, _, err := policybundle.SealArchive(policybundle.Archive{Purpose: "restore", Computer: &policy.Computer{Export: &policy.Setting[bool]{Value: false, Imposed: true}}}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	writeKeptExport(t, dir, "", 0, "")
	if err := os.WriteFile(filepath.Join(dir, installmedia.OrganizationExportDir, policybundle.FileName), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	print := sha256.Sum256(manifest)
	keptFile(t, dir, &enrollmentv1.Organization{ExportManifest: print[:]}, key, now.Add(-time.Hour))
	// Its configuration of the computer cannot be written.
	blocked := filepath.Join(agent, "policy", "computer.json")
	if err := os.MkdirAll(filepath.Join(blocked, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if applied, err := applyKeptOrganization(t.Context(), dir, transfer, true, now); applied || err == nil {
		t.Fatal(applied, err)
	}
	if name := transfer.store.Organization().Name; name != "Orga" {
		t.Fatalf("organization lost: %q", name)
	}
	if err := os.RemoveAll(blocked); err != nil {
		t.Fatal(err)
	}
	if applied, err := applyKeptOrganization(t.Context(), dir, transfer, true, now); !applied || err != nil {
		t.Fatal(applied, err)
	}
	if name := transfer.store.Organization().Name; name != "" || transfer.store.Computer().Export == nil {
		t.Fatal(name, transfer.store.Computer())
	}
}
