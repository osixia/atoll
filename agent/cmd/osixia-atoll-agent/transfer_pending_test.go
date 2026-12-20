package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/secretcode"
	"github.com/osixia/atoll/agent/internal/transferstate"
	"github.com/osixia/atoll/contracts/portable"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

func TestPendingImportRequiresActivationAndDurableAdmission(t *testing.T) {
	ctx := context.Background()
	source, err := policybundle.NewSealer("", false)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("document personnel qui ne doit pas apparaître en clair")
	sum := sha256.Sum256(data)
	file := portable.File{Path: "Documents/lettre.txt", Print: hex.EncodeToString(sum[:]), Size: int64(len(data))}
	var stream bytes.Buffer
	if err := source.SealStream(file.Print, file.Size, bytes.NewReader(data), &stream); err != nil {
		t.Fatal(err)
	}
	key := fakeKey{"export/" + file.Print + ".stream": stream.Bytes()}
	dir := t.TempDir()
	pending, err := openPendingImports(filepath.Join(dir, "pending"), os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	pending.spaces = filepath.Join(dir, "spaces")
	id, err := newPersonID()
	if err != nil {
		t.Fatal(err)
	}
	space := filepath.Join(pending.spaces, id)
	if err := os.MkdirAll(space, 0700); err != nil {
		t.Fatal(err)
	}
	activation, err := secretcode.New()
	if err != nil {
		t.Fatal(err)
	}
	person := policybundle.Person{Key: "source", Name: "Alice", Settings: true, Files: []portable.File{file}}
	if err := pending.Prepare(ctx, id, activation, person, nil, source, key, "1-2", "export"); err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(pending.dir, func(name string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		raw, err := os.ReadFile(name)
		if err == nil && (bytes.Contains(raw, data) || bytes.Contains(raw, []byte(activation))) {
			t.Fatalf("plaintext in %s", name)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	wrong, _ := secretcode.New()
	if err := pending.Unlock(id, wrong); err == nil {
		t.Fatal("wrong activation accepted")
	}
	if err := pending.Apply(ctx, id); err == nil {
		t.Fatal("published without activation")
	}
	if err := pending.Unlock(id, activation); err != nil {
		t.Fatal(err)
	}
	if !pending.NeedsCode(id) {
		t.Fatal("unlock authorized before admission was saved")
	}
	if err := pending.Apply(ctx, id); err == nil {
		t.Fatal("published before admission was saved")
	}
	pending.Relock(id)
	pending.Confirm(id)
	if !pending.NeedsCode(id) {
		t.Fatal("failed admission authorized")
	}
	if err := pending.Unlock(id, activation); err != nil {
		t.Fatal(err)
	}
	pending.Confirm(id)
	// Simulate a payload greater than the free space without writing a
	// large file. Retrying uses the original authenticated descriptor again.
	var fs unix.Statfs_t
	if err := unix.Statfs(space, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Frsize <= 0 || fs.Bavail >= uint64(math.MaxInt64/fs.Frsize) {
		t.Fatal("cannot simulate a payload larger than the test filesystem")
	}
	payload := &pending.entries[id].opened.Archive.People[0].Files[0]
	originalSize := payload.Size
	payload.Size = int64(fs.Bavail)*fs.Frsize + 1
	err = pending.Apply(ctx, id)
	payload.Size = originalSize
	if err == nil || !strings.Contains(err.Error(), "Il manque de la place dans votre espace") {
		t.Fatalf("expected retryable storage error, got %v", err)
	}
	if !pending.Exists(id) {
		t.Fatal("lack of space discarded the pending ciphertext")
	}
	if _, err := os.Stat(filepath.Join(space, portable.PackageName)); !os.IsNotExist(err) {
		t.Fatalf("lack of space published a package: %v", err)
	}
	if err := pending.Apply(ctx, id); err != nil {
		t.Fatal(err)
	}
	if pending.Exists(id) {
		t.Fatal("completed import retained")
	}
	actual, err := os.ReadFile(filepath.Join(space, portable.PackageName, "content", file.Path))
	if err != nil || !bytes.Equal(actual, data) {
		t.Fatalf("content: %q %v", actual, err)
	}
	raw, err := os.ReadFile(filepath.Join(space, portable.PackageName, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var descriptor portable.Package
	if err := json.Unmarshal(raw, &descriptor); err != nil {
		t.Fatal(err)
	}
	if err := descriptor.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPendingImportRestartRequiresCodeAgain(t *testing.T) {
	dir := t.TempDir()
	p, err := openPendingImports(dir, os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := newPersonID()
	code, _ := secretcode.New()
	content, _ := secretcode.New()
	ticket, err := p.ticket(id, code, content)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := policybundle.NewSealer(content, true)
	if err != nil {
		t.Fatal(err)
	}
	header, err := sealer.Manifest(policybundle.Archive{Purpose: "restore", People: []policybundle.Person{{Key: id, Name: "Alice"}}})
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, id)
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ticket)
	if err := os.WriteFile(filepath.Join(target, "activation.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, policybundle.FileName), header, 0600); err != nil {
		t.Fatal(err)
	}
	p, err = openPendingImports(dir, os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Unlock(id, code); err != nil {
		t.Fatal(err)
	}
	p.Confirm(id)
	if p.NeedsCode(id) {
		t.Fatal("confirmed admission lost")
	}
	p, err = openPendingImports(dir, os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !p.NeedsCode(id) {
		t.Fatal("restart silently admitted")
	}
	if err := p.Unlock(id, code); err != nil {
		t.Fatal(err)
	}
	if err := p.ReconcilePeople(func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if p.Exists(id) || !p.Any() {
		t.Fatal("quarantine lost recovery dependency")
	}
	kept, err := os.ReadFile(filepath.Join(dir, ".orphan-"+id, policybundle.FileName))
	if err != nil || !bytes.Equal(kept, header) {
		t.Fatal("quarantine destroyed encrypted data")
	}
	p, err = openPendingImports(dir, os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Any() {
		t.Fatal("restart forgot quarantined recovery dependency")
	}
	if err := p.ReconcilePeople(func(candidate string) bool { return candidate == id }); err != nil {
		t.Fatal(err)
	}
	if !p.Exists(id) || !p.NeedsCode(id) || p.quarantined.Load() != 0 {
		t.Fatal("restored person did not recover the locked import")
	}
	if err := p.Unlock(id, code); err != nil {
		t.Fatal(err)
	}
}

func TestPersonalAccessStaysPrivateUntilRestoredInNewVault(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	pending, err := openPendingImports(filepath.Join(dir, "pending"), os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	pending.spaces = filepath.Join(dir, "spaces")
	pending.sealer, err = personaldir.OpenSealer(filepath.Join(dir, "seal.key"), filepath.Join(dir, "seals.json"))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := newPersonID()
	space := filepath.Join(pending.spaces, id)
	if err := os.MkdirAll(space, 0700); err != nil {
		t.Fatal(err)
	}
	wifi := &netvmv1.Config{WifiEnabled: true, Connections: []*netvmv1.Connection{{Id: "0123456789ab", Ssid: []byte("Travail"), Security: netvmv1.Security_SECURITY_PERSONAL, Password: "private-wifi-password"}}}
	raw, _ := proto.Marshal(wifi)
	tokens := []byte(`{"https://catalogue.example.test":"private-catalogue-token"}`)
	person := policybundle.Person{Key: "source", Name: "Alice", Agent: transferstate.State{"wifi.pb": raw, "catalog-tokens.json": tokens}, Secrets: []string{"personal-wifi:0123456789ab", transferstate.CatalogKey("https://catalogue.example.test")}}
	source, err := policybundle.NewSealer("", false)
	if err != nil {
		t.Fatal(err)
	}
	activation, _ := secretcode.New()
	if err := pending.Prepare(ctx, id, activation, person, nil, source, fakeKey{}, "1-2", "export"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(space, personaldir.Name)); !os.IsNotExist(err) {
		t.Fatal("personal access published before activation")
	}
	if err := pending.Unlock(id, activation); err != nil {
		t.Fatal(err)
	}
	pending.Confirm(id)
	if err := pending.Apply(ctx, id); err != nil {
		t.Fatal(err)
	}
	private, err := personaldir.OpenReadOnly(space, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	sealed := pending.sealer.Seal(private, id)
	envelope, err := sealed.Read(transferStateFile, 2*transferstate.MaxBytes)
	private.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(envelope, []byte("wifi.pb")) {
		t.Fatal("private import state missing")
	}
	manifest, err := os.ReadFile(filepath.Join(space, portable.PackageName, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(manifest, []byte("private-wifi-password")) || bytes.Contains(manifest, []byte("private-catalogue-token")) {
		t.Fatal("public handoff exposed access")
	}
	vaults := &vaults{uid: uint32(os.Getuid())}
	vaults.open.Store(true)
	transfer := &policyTransfer{vaults: vaults, pending: pending, sealer: pending.sealer, person: func() string { return id }}
	if err := transfer.completePersonalState(ctx); err != nil {
		t.Fatal(err)
	}
	private, err = personaldir.OpenReadOnly(space, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer private.Close()
	restored, err := private.Read("wifi.pb", 256<<10)
	if err != nil {
		t.Fatal(err)
	}
	var got netvmv1.Config
	if err := proto.Unmarshal(restored, &got); err != nil {
		t.Fatal(err)
	}
	if got.Connections[0].Password != "private-wifi-password" {
		t.Fatal("personal access changed")
	}
	if err := transfer.completePersonalState(ctx); err != nil {
		t.Fatal("completion is not idempotent", err)
	}
	catalogue, err := os.ReadFile(filepath.Join(space, portable.PackageName, "content", "catalogs", "tokens.json"))
	if err != nil || !bytes.Equal(catalogue, tokens) {
		t.Fatal("selected catalogue token lost", err)
	}
}

// The catalogs of a person, alone in an import, wait for their activation,
// then are sealed in their new space, where they are read as there; the
// export reads them back from it, as osixia-atoll-agent sealed them.
func TestImportedCatalogsSealedInTheNewSpace(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	pending, err := openPendingImports(filepath.Join(dir, "pending"), os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	pending.spaces = filepath.Join(dir, "spaces")
	pending.sealer, err = personaldir.OpenSealer(filepath.Join(dir, "seal.key"), filepath.Join(dir, "seals.json"))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := newPersonID()
	space := filepath.Join(pending.spaces, id)
	if err := os.MkdirAll(space, 0700); err != nil {
		t.Fatal(err)
	}
	own := &catalogtrust.File{Version: catalogtrust.Version, Catalogs: []catalogtrust.Catalog{{URL: "https://atelier.example.test/catalog.json", Publisher: "atelier", Name: "Atelier", ServerPin: strings.Repeat("a", 64), Key: bytes.Repeat([]byte{4}, 32)}}, Removed: []string{"osixia"}}
	source, err := policybundle.NewSealer("", false)
	if err != nil {
		t.Fatal(err)
	}
	activation, _ := secretcode.New()
	if err := pending.Prepare(ctx, id, activation, policybundle.Person{Key: "source", Name: "Alice", Catalogs: own}, nil, source, fakeKey{}, "1-2", "export"); err != nil {
		t.Fatal(err)
	}
	if !pending.Exists(id) {
		t.Fatal("catalogs alone not kept for the activation")
	}
	if err := pending.Unlock(id, activation); err != nil {
		t.Fatal(err)
	}
	pending.Confirm(id)
	if err := pending.Apply(ctx, id); err != nil {
		t.Fatal(err)
	}
	private, err := personaldir.OpenReadOnly(space, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	got := newOwnCatalogs()
	got.Reload(pending.sealer.Seal(private, id))
	private.Close()
	if f := got.File(); len(f.Catalogs) != 1 || f.Catalogs[0].Publisher != "atelier" || len(f.Removed) != 1 {
		t.Fatalf("catalogs in the new space: %+v", f)
	}
	transfer := &policyTransfer{vaults: &vaults{uid: uint32(os.Getuid()) + 1}, sealer: pending.sealer}
	if read, err := transfer.sourceCatalogs(exportSpace{space, uint32(os.Getuid())}, id); err != nil || read == nil || read.Catalogs[0].URL != own.Catalogs[0].URL {
		t.Fatalf("export: %+v %v", read, err)
	}
	if read, err := transfer.sourceCatalogs(exportSpace{space, uint32(os.Getuid())}, "other"); err != nil || read != nil {
		t.Fatalf("sealed for another person read: %+v %v", read, err)
	}
}
