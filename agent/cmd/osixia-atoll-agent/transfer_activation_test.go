package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/secretcode"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/portable"
)

// activationExport exports, with the option, the organization, the
// computer and its person, named Lucie, on key.
func activationExport(t *testing.T, key fakeKey) (from *policyTransfer, dir string, activations []*agentv1.TransferActivation) {
	t.Helper()
	from, store := computer(t, key)
	_, _ = store.SetOrganization(policy.Organization{Name: "Atelier"})
	_, _ = store.Set(from.person(), policy.Policy{ScreenReader: &policy.Setting[bool]{Value: true}})
	selection := &agentv1.TransferSelection{Purpose: "restore", Organization: true, Computer: true, BaseState: true, ActivationCodes: true,
		People: []*agentv1.TransferPerson{{Key: from.person(), Name: "Lucie", Policy: true}}}
	dir, code, activations, err := from.exportContext(t.Context(), &agentv1.Request{UsbDevice: "1-2", Enabled: true, Transfer: selection}, &referenceOmissions{})
	if err != nil || code != "" {
		t.Fatal(code, err)
	}
	return from, dir, activations
}

func TestExportWithActivationCodes(t *testing.T) {
	key := fakeKey{}
	from, store := computer(t, key)
	_, _ = store.SetOrganization(policy.Organization{Name: "Atelier"})
	selection := func() *agentv1.TransferSelection {
		return &agentv1.TransferSelection{Purpose: "restore", Organization: true, Computer: true, ActivationCodes: true,
			People: []*agentv1.TransferPerson{{Key: from.person(), Name: "Lucie", Policy: true}}}
	}
	// Not without people, nor for a copy on this computer.
	empty := selection()
	empty.People = nil
	if _, _, activations, err := from.exportContext(t.Context(), &agentv1.Request{UsbDevice: "1-2", Enabled: true, Transfer: empty}, &referenceOmissions{}); !errors.Is(err, errActivationExport) || activations != nil || len(key) != 0 {
		t.Fatalf("without people: %v, %d files", err, len(key))
	}
	from.mu.Lock()
	_, _, err := from.exportTo(t.Context(), &agentv1.Request{UsbDevice: "1-2", Enabled: true, Transfer: selection()}, &referenceOmissions{}, key, true)
	from.mu.Unlock()
	if !errors.Is(err, errActivationExport) {
		t.Fatal("a local copy drew codes", err)
	}
	// Without the option: no code, nothing sealed.
	plain := selection()
	plain.ActivationCodes = false
	dir, _, activations, err := from.exportContext(t.Context(), &agentv1.Request{UsbDevice: "1-2", Enabled: true, Transfer: plain}, &referenceOmissions{})
	if err != nil || activations != nil {
		t.Fatal(activations, err)
	}
	if b, err := policybundle.Open(key[dir+"/"+policybundle.FileName], ""); err != nil || b.Archive.People[0].Activation != nil {
		t.Fatal("sealed without the option", err)
	}
	// Not a model: each import of it draws its own code.
	model := selection()
	model.Purpose, model.Organization, model.Computer, model.BaseState = "model", false, false, true
	if _, _, activations, err := from.exportContext(t.Context(), &agentv1.Request{UsbDevice: "1-2", Enabled: true, Transfer: model}, &referenceOmissions{}); !errors.Is(err, errActivationExport) || activations != nil {
		t.Fatal("model", activations, err)
	}

	key = fakeKey{}
	_, dir, activations = activationExport(t, key)
	if len(activations) != 1 || activations[0].Name != "Lucie" {
		t.Fatalf("activations: %v", activations)
	}
	code := activations[0].Code
	if _, ok := secretcode.Normalize(code); !ok {
		t.Fatal("not an activation code", code)
	}
	for name, data := range key {
		if bytes.Contains(data, []byte(code)) {
			t.Fatal("activation code in", name)
		}
	}
	b, err := policybundle.Open(key[dir+"/"+policybundle.FileName], "")
	if err != nil {
		t.Fatal(err)
	}
	p := b.Archive.People[0]
	print := sha256.Sum256([]byte(code))
	if p.Activation == nil || !bytes.Equal(p.Activation.Code, print[:]) || p.Policy.ScreenReader == nil || len(p.Files) != 0 || len(p.Agent) != 0 {
		t.Fatalf("person in the manifest: %+v", p)
	}
	if _, ok := key[dir+"/"+p.Activation.Header+policybundle.PersonExt]; !ok {
		t.Fatal("her part not written")
	}
}

// importingComputer is a computer ready to import people, their data
// waiting, and to let them in, its person chosen by *chosen.
func importingComputer(t *testing.T, key fakeKey, chosen *string) *policyTransfer {
	t.Helper()
	to, _ := computer(t, key)
	agent := t.TempDir()
	var err error
	if to.pending, err = openPendingImports(filepath.Join(agent, "imports"), os.Getuid(), nil); err != nil {
		t.Fatal(err)
	}
	to.pending.spaces = filepath.Join(agent, "spaces")
	if to.admitted, err = openAdmissions(filepath.Join(agent, "admissions.json"), func() string { return *chosen }, func() bool { return false }, func(string) error { return errAdmissionWrong }); err != nil {
		t.Fatal(err)
	}
	a := to.admitted
	a.pendingExists, a.pendingNeeds = to.pending.Exists, to.pending.NeedsCode
	a.pendingConfirm, a.pendingRelock, a.pendingUnlock = to.pending.Confirm, to.pending.Relock, to.pending.Unlock
	return to
}

// importAll reads the export at file with password, then imports all of
// it; the activation codes it gives.
func importAll(t *testing.T, to *policyTransfer, file *agentv1.UsbFile, password string) []*agentv1.TransferActivation {
	t.Helper()
	_, _, _, preview, err := to.importArchive(t.Context(), &agentv1.Request{UsbFile: file, PolicyPassword: password})
	if err != nil {
		t.Fatal(err)
	}
	preview.Apply = true
	if _, _, _, _, err := to.importArchive(t.Context(), &agentv1.Request{UsbFile: file, PolicyPassword: password, Transfer: preview}); err != nil {
		t.Fatal(err)
	}
	return to.takeCodes(preview.OperationId)
}

// admitWith lets id in by code, a wrong code refused and counted first.
func admitWith(t *testing.T, to *policyTransfer, chosen *string, id, code string) {
	t.Helper()
	a := to.admitted
	*chosen = id
	if a.isAdmitted(id) || !to.pending.Sealed(id) || !a.Required() || !a.State().CodePending {
		t.Fatal("let in without her code")
	}
	wrong, _ := secretcode.New()
	if err := a.Admit(wrong); !errors.Is(err, errAdmissionWrong) || a.tries.Refused(id) != 1 || !to.pending.Sealed(id) {
		t.Fatal("wrong code", err, a.tries.Refused(id))
	}
	if err := a.Admit(code); err != nil {
		t.Fatal(err)
	}
	if !a.isAdmitted(id) || a.Required() || to.pending.Sealed(id) || to.pending.NeedsCode(id) || a.tries.Refused(id) != 0 {
		t.Fatal("not let in by her code")
	}
}

// An export with the option and an export code, imported by the
// administrator: its person waits for the code drawn at the export, none
// other drawn.
func TestImportOfExportWithActivationCodes(t *testing.T) {
	key := fakeKey{}
	from, store := computer(t, key)
	_, _ = store.SetOrganization(policy.Organization{Name: "Atelier"})
	selection := &agentv1.TransferSelection{Purpose: "restore", Organization: true, Computer: true, BaseState: true, ActivationCodes: true,
		People: []*agentv1.TransferPerson{{Key: from.person(), Name: "Lucie", Policy: true}}}
	dir, exportCode, activations, err := from.exportContext(t.Context(), &agentv1.Request{UsbDevice: "1-2", Transfer: selection}, &referenceOmissions{})
	if err != nil || exportCode == "" || len(activations) != 1 {
		t.Fatal(exportCode, activations, err)
	}
	chosen := ""
	to := importingComputer(t, key, &chosen)
	got := importAll(t, to, &agentv1.UsbFile{BusId: "1-2", Path: dir + "/" + policybundle.FileName}, exportCode)
	if len(got) != 1 || got[0].Name != "Lucie" || got[0].Code != "" {
		t.Fatalf("codes of the import: %v", got)
	}
	admitWith(t, to, &chosen, got[0].Person, activations[0].Code)
}

// A file whose export was made with the option: its person starts with her
// activation code, a wrong one counted, even without an administrator code.
func TestKeptPeopleWithActivationCode(t *testing.T) {
	key := fakeKey{}
	_, folder, activations := activationExport(t, key)
	chosen := ""
	tr := importingComputer(t, nil, &chosen)
	dir := keptOrganizationDir(t.TempDir())
	export := filepath.Join(dir, installmedia.OrganizationExportDir)
	if err := os.MkdirAll(export, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range key {
		if err := os.WriteFile(filepath.Join(export, strings.TrimPrefix(name, folder+"/")), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	manifest := sha256.Sum256(key[folder+"/"+policybundle.FileName])
	keptFile(t, dir, &enrollmentv1.Organization{ExportManifest: manifest[:]}, signing, time.Now().Add(-time.Hour))
	if applied, err := applyKeptOrganization(t.Context(), dir, tr, tr.people.New(), time.Now()); !applied || err != nil {
		t.Fatal(applied, err)
	}
	if changed, err := applyKeptPeople(t.Context(), dir, tr, time.Now()); !changed || err != nil {
		t.Fatal(changed, err)
	}
	var lucie string
	for _, p := range tr.people.List() {
		if p.Name == "Lucie" {
			lucie = p.Id
		}
	}
	admitWith(t, tr, &chosen, lucie, activations[0].Code)
	// Her data now wait as those of an import, bound to her.
	if entry, err := readPendingImport(filepath.Join(tr.pending.dir, lucie)); err != nil || entry.ticket.Bound != "" {
		t.Fatal("not settled", err)
	}
}

// Her part, sealed under her code: nothing in clear on the key nor on the
// computer, adopted as it is, opened by her code alone, then published in
// her space.
func TestSealedPersonDataOpensWithItsCode(t *testing.T) {
	ctx := context.Background()
	content, _ := secretcode.New()
	sealer, err := policybundle.NewSealer(content, true)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("document personnel qui ne doit pas apparaître en clair")
	sum := sha256.Sum256(data)
	file := portable.File{Path: "Documents/lettre.txt", Print: hex.EncodeToString(sum[:]), Size: int64(len(data))}
	key := fakeKey{}
	writer := &fakeExport{k: key, dir: "export"}
	streams := &sealedWriter{w: writer, content: content}
	reader, pipe := io.Pipe()
	go func() { pipe.CloseWithError(sealer.SealStream(file.Print, file.Size, bytes.NewReader(data), pipe)) }()
	if err := streams.Write(ctx, file.Print+".stream", reader, streamSize(sealer, file.Size)); err != nil {
		t.Fatal(err)
	}
	a := policybundle.Archive{Purpose: "restore", People: []policybundle.Person{{Key: "source", Name: "Alice", Settings: true, Files: []portable.File{file}}}}
	activation, err := sealPerson(ctx, &a, 0, content, sealer, streams.streams, writer)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Validate(); err != nil || len(a.People[0].Files) != 0 || a.People[0].Settings {
		t.Fatal("left in the manifest", err)
	}
	for name, raw := range key {
		if bytes.Contains(raw, data) || bytes.Contains(raw, []byte(file.Print)) || bytes.Contains(raw, []byte(content)) {
			t.Fatal("in clear on the key:", name)
		}
	}
	dir := t.TempDir()
	pending, err := openPendingImports(filepath.Join(dir, "pending"), os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	pending.spaces = filepath.Join(dir, "spaces")
	id, _ := newPersonID()
	space := filepath.Join(pending.spaces, id)
	if err := os.MkdirAll(space, 0o700); err != nil {
		t.Fatal(err)
	}
	// A stream changed on the key is refused.
	name := "export/" + streams.streams[0].Name + policybundle.SealedExt
	good := key[name]
	key[name] = append(bytes.Clone(good), 0)
	if err := pending.Adopt(ctx, id, a.People[0], key, "1-2", "export"); err == nil || pending.Exists(id) {
		t.Fatal("longer stream adopted", err)
	}
	key[name] = good
	if err := pending.Adopt(ctx, id, a.People[0], key, "1-2", "export"); err != nil {
		t.Fatal(err)
	}
	// Read again at a start, still sealed.
	if pending, err = openPendingImports(filepath.Join(dir, "pending"), os.Getuid(), nil); err != nil || !pending.Sealed(id) || !pending.NeedsCode(id) {
		t.Fatal("not kept sealed", err)
	}
	pending.spaces = filepath.Join(dir, "spaces")
	wrong, _ := secretcode.New()
	if err := pending.Unlock(id, wrong); !errors.Is(err, errAdmissionWrong) || !pending.Sealed(id) {
		t.Fatal("wrong code", err)
	}
	if err := pending.Unlock(id, activation.Code); err != nil {
		t.Fatal(err)
	}
	pending.Confirm(id)
	if err := filepath.WalkDir(pending.dir, func(name string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		raw, err := os.ReadFile(name)
		if err == nil && (bytes.Contains(raw, data) || bytes.Contains(raw, []byte(activation.Code)) || bytes.Contains(raw, []byte(content))) {
			t.Fatalf("in clear in %s", name)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := pending.Apply(ctx, id); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(space, portable.PackageName, "content", file.Path)); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("content: %q %v", got, err)
	}
}

// An export with a person sealed under her code and one without, imported
// by the administrator: the first waits for the code of the export, her
// data opened by it alone; the second has a new code drawn, as today.
func TestImportOfSealedAndPlainPeople(t *testing.T) {
	ctx := t.Context()
	content, _ := secretcode.New()
	sealer, err := policybundle.NewSealer(content, true)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("document personnel qui ne doit pas apparaître en clair")
	sum := sha256.Sum256(data)
	file := portable.File{Path: "Documents/lettre.txt", Print: hex.EncodeToString(sum[:]), Size: int64(len(data))}
	key := fakeKey{}
	writer := &fakeExport{k: key, dir: "export"}
	streams := &sealedWriter{w: writer, content: content}
	reader, pipe := io.Pipe()
	go func() { pipe.CloseWithError(sealer.SealStream(file.Print, file.Size, bytes.NewReader(data), pipe)) }()
	if err := streams.Write(ctx, file.Print+".stream", reader, streamSize(sealer, file.Size)); err != nil {
		t.Fatal(err)
	}
	a := policybundle.Archive{Purpose: "restore", People: []policybundle.Person{
		{Key: "alice", Name: "Alice", Settings: true, Files: []portable.File{file}},
		{Key: "bob", Name: "Bob", Catalogs: &catalogtrust.File{Version: catalogtrust.Version}},
	}}
	activation, err := sealPerson(ctx, &a, 0, content, sealer, streams.streams, writer)
	if err != nil {
		t.Fatal(err)
	}
	manifest, _, err := policybundle.SealArchive(a, "", false)
	if err != nil {
		t.Fatal(err)
	}
	key["export/"+policybundle.FileName] = manifest
	chosen := ""
	to := importingComputer(t, key, &chosen)
	got := importAll(t, to, &agentv1.UsbFile{BusId: "1-2", Path: "export/" + policybundle.FileName}, "")
	codes := map[string]*agentv1.TransferActivation{}
	for _, c := range got {
		codes[c.Name] = c
	}
	alice, bob := codes["Alice"], codes["Bob"]
	if len(got) != 2 || alice == nil || bob == nil || alice.Code != "" || bob.Code == "" {
		t.Fatalf("codes of the import: %v", got)
	}
	if to.pending.Sealed(bob.Person) || !to.pending.Exists(bob.Person) {
		t.Fatal("Bob not as an import makes him")
	}
	if err := filepath.WalkDir(to.pending.dir, func(name string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		raw, err := os.ReadFile(name)
		if err == nil && (bytes.Contains(raw, data) || bytes.Contains(raw, []byte(content))) {
			t.Fatalf("in clear in %s", name)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	admitWith(t, to, &chosen, alice.Person, activation.Code)
	space := filepath.Join(to.pending.spaces, alice.Person)
	if err := os.MkdirAll(space, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := to.pending.Apply(ctx, alice.Person); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(space, portable.PackageName, "content", file.Path)); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("content: %q %v", got, err)
	}
}
