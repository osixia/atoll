package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/transferfiles"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

func TestOfflineBaseModelCarriesAndChecksImage(t *testing.T) {
	key := fakeKey{}
	from, sourceStore := computer(t, key)
	to, dest := computer(t, key)
	public, private, _ := ed25519.GenerateKey(nil)
	setup := func(tr *policyTransfer) {
		dir := t.TempDir()
		trusted, err := envlist.Open(filepath.Join(dir, "islets.json"), nil)
		if err != nil {
			t.Fatal(err)
		}
		tr.islets = &islets{trusted: trusted, images: filepath.Join(dir, "images"), session: os.Getuid(), keys: func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }}
	}
	setup(from)
	setup(to)
	prepareImageImportTest(t, to)
	to.islets.initialImages = dest.WithInitialImages
	manifest, source, print := imageFile(t, "the base disk, with no personal overlay", nil)
	signature := isletfile.Sign(manifest, private)
	var m isletfile.Manifest
	m, verified, err := isletfile.VerifyManifest(manifest, signature, from.islets.keys())
	if err != nil || !verified {
		t.Fatal(err)
	}
	mismatched := &policybundle.Bundle{Archive: policybundle.Archive{
		Images: []policybundle.Image{{Manifest: manifest, Signature: signature}},
		People: []policybundle.Person{{
			Islets: []string{"internet"},
			Policy: policy.Policy{Islets: map[string]policy.Islet{
				"internet": {Image: "another/internet", InitialImage: print},
			}},
		}},
	}}
	if err := to.receiveImages(t.Context(), key, "1-2", "", mismatched); err == nil || !strings.Contains(err.Error(), "ne correspond pas") {
		t.Fatalf("expected refusal of mismatched publisher before reading the disk, got %v", err)
	}
	if err = isletimages.Keep(from.islets.images, m, manifest, signature, source, os.Getuid(), nil); err != nil {
		t.Fatal(err)
	}
	e, err := from.islets.trusted.Add(envlist.Identity{Publisher: "osixia", Islet: "internet", Image: print, Version: "1", Tag: "13", Person: from.person()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sourceStore.Set(from.person(), policy.Policy{ScreenReader: &policy.Setting[bool]{Value: true}}); err != nil {
		t.Fatal(err)
	}
	dir, code, err := from.export(&agentv1.Request{UsbDevice: "1-2", Transfer: &agentv1.TransferSelection{Purpose: "model", BaseState: true, People: []*agentv1.TransferPerson{{Key: from.person(), Name: "Modèle", Policy: true, Islets: []string{e.ID}}}}})
	if err != nil {
		t.Fatal(err)
	}
	file := &agentv1.UsbFile{BusId: "1-2", Path: dir + "/" + policybundle.FileName}
	_, _, _, preview, err := to.importArchive(context.Background(), &agentv1.Request{UsbFile: file, PolicyPassword: code})
	if err != nil || len(preview.People[0].Islets) != 1 {
		t.Fatal(err)
	}
	preview.Apply = true
	preview.People[0].Policy = false
	preview.People[0].Name = "Alice"
	original := key[dir+"/"+print+".stream"]
	key[dir+"/"+print+".stream"] = original[:len(original)-1]
	if _, _, _, _, err = to.importArchive(context.Background(), &agentv1.Request{UsbFile: file, PolicyPassword: code, Transfer: preview}); err == nil {
		t.Fatal("truncated image accepted")
	}
	if len(to.people.List()) != 1 {
		t.Fatal("person published despite missing image")
	}
	key[dir+"/"+print+".stream"] = original
	if _, _, _, _, err = to.importArchive(context.Background(), &agentv1.Request{UsbFile: file, PolicyPassword: code, Transfer: preview}); err != nil {
		t.Fatal(err)
	}
	personalImages := openImportedImageTest(t, to, preview.OperationId)
	if isletimages.Has(to.islets.images, print) || !isletimages.Has(personalImages, print) || !isletimages.Portable(personalImages, print) {
		t.Fatal("offline image missing")
	}
	people := to.people.List()
	p, _ := dest.Get(people[1].Id)
	if len(p.Islets) != 1 || p.ScreenReader != nil {
		t.Fatal("selected islet missing or unselected policy imported")
	}
	for key, islet := range p.Islets {
		if islet.InitialImage != print {
			t.Fatal("exact base image lost")
		}
		if islet.InitialTag != "13" {
			t.Fatalf("chosen tag lost: %q", islet.InitialTag)
		}
		named := policy.Named{Key: key, Image: islet.Image}
		if !p.Initial(named, print) || p.Initial(named, "other") || len(p.InitialIslets()) != 1 {
			t.Fatal("offline creation must authorize only the imported signed image")
		}
		if islet.Installed != nil && islet.Installed.Value {
			t.Fatal("free source guest became imposed")
		}
		entry, err := to.islets.trusted.Add(envlist.Identity{Publisher: "osixia", Islet: "internet", Image: print, Version: "1", Person: people[1].Id, Instance: key}, nil)
		if err != nil {
			t.Fatal(err)
		}
		consume := consumeInitialSettings(dest, to.islets.trusted, func() string { return people[1].Id }, nil)
		if err := consume([]string{entry.ID}); err != nil {
			t.Fatal(err)
		}
		after, err := dest.Get(people[1].Id)
		if err != nil {
			t.Fatal(err)
		}
		if after.Islets[key].InitialImage != "" || after.Islets[key].InitialTag != "" {
			t.Fatal("initial grant survived first start")
		}
		if after.Initial(named, print) {
			t.Fatal("initial grant still authorizes the image after first creation")
		}
		if after.Islets[key].Installed != nil && after.Islets[key].Installed.Value {
			t.Fatal("consuming initial grant imposed presence")
		}
		to.islets.pruneImages()
		if !isletimages.Has(personalImages, print) {
			t.Fatal("prune removed an image still used by an islet")
		}
	}
}

func TestOfflineModelTransfersUnverifiedImage(t *testing.T) {
	t.Run("unsigned", func(t *testing.T) { testOfflineModelTransfersUnverifiedImage(t, false) })
	t.Run("unknown signature", func(t *testing.T) { testOfflineModelTransfersUnverifiedImage(t, true) })
}

func testOfflineModelTransfersUnverifiedImage(t *testing.T, signed bool) {
	usb := fakeKey{}
	from, _ := computer(t, usb)
	to, store := computer(t, usb)
	prepareImageImportTest(t, to)
	for _, transfer := range []*policyTransfer{from, to} {
		dir := t.TempDir()
		trusted, err := envlist.Open(filepath.Join(dir, "islets.json"), nil)
		if err != nil {
			t.Fatal(err)
		}
		transfer.islets = &islets{
			trusted: trusted, images: filepath.Join(dir, "images"), session: os.Getuid(),
			keys: func() []isletfile.Key { return nil },
		}
	}
	manifest, disk, hash := imageFile(t, "unsigned disk", nil)
	m, err := isletfile.ParseManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var signature []byte
	public, private, _ := ed25519.GenerateKey(nil)
	if signed {
		signature = isletfile.Sign(manifest, private)
	}
	if err := isletimages.Keep(from.islets.images, m, manifest, signature, disk, os.Getuid(), nil); err != nil {
		t.Fatal(err)
	}
	entry, err := from.islets.trusted.Add(envlist.Identity{Image: hash, Person: from.person()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir, code, err := from.export(&agentv1.Request{
		UsbDevice: "1-2",
		Transfer: &agentv1.TransferSelection{Purpose: "model", BaseState: true, People: []*agentv1.TransferPerson{
			{Key: from.person(), Name: "Modèle", Islets: []string{entry.ID}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := &agentv1.Request{UsbFile: &agentv1.UsbFile{BusId: "1-2", Path: dir + "/" + policybundle.FileName}, PolicyPassword: code}
	_, _, _, preview, err := to.importArchive(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	preview.Apply = true
	req.Transfer = preview
	to.islets.verifiedOnly = func() bool { return true }
	if _, _, _, _, err := to.importArchive(t.Context(), req); err == nil || len(to.people.List()) != 1 {
		t.Fatal("unsigned import accepted by a destination that requires signatures")
	}
	to.islets.verifiedOnly = func() bool { return false }
	if signed {
		revokedStore, err := policystore.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := revokedStore.SetOrganization(policy.Organization{RevokedKeys: []string{hex.EncodeToString(public)}}); err != nil {
			t.Fatal(err)
		}
		if _, err := revokedStore.SetOrganization(policy.Organization{}); err != nil {
			t.Fatal(err)
		}
		to.store = revokedStore
		if _, _, _, _, err := to.importArchive(t.Context(), req); err == nil || len(to.people.List()) != 1 {
			t.Fatal("revoked signature was accepted as unknown")
		}
		to.store = store
	}
	if _, _, _, _, err := to.importArchive(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	p, err := store.Get(to.people.List()[1].Id)
	if err != nil || len(p.InitialIslets()) != 1 {
		t.Fatalf("missing initial grant: %v, %v", p.InitialIslets(), err)
	}
	named := p.InitialIslets()[0]
	personalImages := openImportedImageTest(t, to, preview.OperationId)
	if named.Image != "" || !p.Initial(named, hash) || isletimages.Has(to.islets.images, hash) || !isletimages.Portable(personalImages, hash) {
		t.Fatal("unsigned image was not preserved as an exact image without publisher")
	}
	agent, _, _ := testIslets(t, false)
	agent.images = personalImages
	agent.applied = func() policy.Policy { return p }
	agent.verifiedOnly = func() bool { return true }
	if _, err := agent.add(t.Context(), manifest, signature, named.Key); err == nil {
		t.Fatal("initial grant bypassed the signature requirement")
	}
	agent.verifiedOnly = func() bool { return false }
	if _, err := agent.add(t.Context(), manifest, signature, "other"); err == nil {
		t.Fatal("initial grant admitted a different instance")
	}
	if signed {
		if _, err := agent.add(t.Context(), manifest, nil, named.Key); err == nil {
			t.Fatal("omitting the signature bypassed the stored manifest binding")
		}
		agent.revokedKeys = func() []string { return []string{hex.EncodeToString(public)} }
		if _, err := agent.add(t.Context(), manifest, signature, named.Key); err == nil {
			t.Fatal("signature revoked after import was accepted at first creation")
		}
		agent.revokedKeys = nil
	}
	id, err := agent.add(t.Context(), manifest, signature, named.Key)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range agent.trusted.Entries() {
		if entry.ID == id && entry.Instance == named.Key && entry.Publisher == "" {
			return
		}
	}
	t.Fatal("agent did not retain the unsigned instance binding")
}

func TestBaseModelCapturesLocalNameOnly(t *testing.T) {
	dir := t.TempDir()
	record := filepath.Join(dir, "islets", "islet-00000001", "islet.json")
	if err := os.MkdirAll(filepath.Dir(record), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(record, []byte(`{"name":"Mon bureau","memoryMiB":9000}`), 0600); err != nil {
		t.Fatal(err)
	}
	tree, err := transferfiles.Open(dir, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close()
	person := policybundle.Person{
		SourceIslets: map[string]string{"internet": "islet-00000001"},
		Policy: policy.Policy{Islets: map[string]policy.Islet{"internet": {
			Image: "osixia/internet", Name: &policy.Setting[string]{Value: "Internet"},
		}}},
	}
	if err := captureBaseNames(tree, &person); err != nil {
		t.Fatal(err)
	}
	named := policy.Named{Key: "internet", Image: "osixia/internet"}
	rule := person.Policy.IsletOf(named)
	if rule.FirstName() != "Mon bureau" || rule.MemoryMiB != nil {
		t.Fatal("local name missing or source resources copied")
	}
	person.Policy.Imposed = true
	if person.Policy.IsletOf(named).FirstName() != "Internet" {
		t.Fatal("local name replaced the imposed name")
	}
}

func TestImportedCatalogTrustIsScopedAndRevocationWins(t *testing.T) {
	transfer, store := computer(t, fakeKey{})
	public, private, _ := ed25519.GenerateKey(nil)
	manifest, _, hash := imageFile(t, "a private catalogue image", nil)
	var image isletfile.Manifest
	if err := json.Unmarshal(manifest, &image); err != nil {
		t.Fatal(err)
	}
	image.Publisher.ID = "atelier"
	manifest, _ = json.Marshal(image)
	signature := isletfile.Sign(manifest, private)
	own := &catalogtrust.File{Version: catalogtrust.Version, Catalogs: []catalogtrust.Catalog{{Name: "Atelier", URL: "https://catalogue.example.test", Publisher: "atelier", ServerPin: strings.Repeat("a", 64), Key: public}}}
	archive := policybundle.Archive{Purpose: "model", BaseState: true, Images: []policybundle.Image{{Manifest: manifest, Signature: signature}}, People: []policybundle.Person{{Key: "source", Name: "Alice", Catalogs: own}}}
	selection := &agentv1.TransferSelection{People: []*agentv1.TransferPerson{{Key: "source", Policy: true, Catalogs: true}}}
	keys, err := transfer.importImageKeys(archive, selection)
	if err != nil {
		t.Fatal(err)
	}
	if _, verified, err := isletfile.VerifyManifest(manifest, signature, keys); err != nil || !verified {
		t.Fatal("selected person's catalogue not usable offline", err, hash)
	}
	selection.People[0].Catalogs = false
	keys, err = transfer.importImageKeys(archive, selection)
	if err != nil {
		t.Fatal(err)
	}
	if _, verified, _ := isletfile.VerifyManifest(manifest, signature, keys); verified {
		t.Fatal("unselected trust copied")
	}
	selection.People[0].Catalogs = true
	if _, err := store.SetOrganization(policy.Organization{Name: "Destination", RevokedKeys: []string{hex.EncodeToString(public)}}); err != nil {
		t.Fatal(err)
	}
	keys, err = transfer.importImageKeys(archive, selection)
	if err != nil {
		t.Fatal(err)
	}
	if _, verified, _ := isletfile.VerifyManifest(manifest, signature, keys); verified {
		t.Fatal("import resurrected a revoked signing key")
	}
}

func prepareImageImportTest(t *testing.T, tr *policyTransfer) {
	t.Helper()
	dir := t.TempDir()
	var err error
	tr.pending, err = openPendingImports(filepath.Join(dir, "pending"), os.Getuid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	tr.pending.spaces = filepath.Join(dir, "spaces")
	os.MkdirAll(tr.pending.spaces, 0700)
	tr.admitted, err = openAdmissions(filepath.Join(dir, "admissions.json"), tr.person, func() bool { return false }, nil)
	if err != nil {
		t.Fatal(err)
	}
}
func openImportedImageTest(t *testing.T, tr *policyTransfer, operation string) string {
	t.Helper()
	codes := tr.takeCodes(operation)
	if len(codes) != 1 {
		t.Fatalf("activations: %d", len(codes))
	}
	id := codes[0].Person
	if !tr.pending.Exists(id) {
		t.Fatal("images not encrypted in pending import")
	}
	if err := tr.pending.Unlock(id, codes[0].Code); err != nil {
		t.Fatal(err)
	}
	tr.pending.Confirm(id)
	if err := os.MkdirAll(filepath.Join(tr.pending.spaces, id), 0700); err != nil {
		t.Fatal(err)
	}
	if err := tr.pending.Apply(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(tr.pending.spaces, id, "islets", "references", "images")
}
