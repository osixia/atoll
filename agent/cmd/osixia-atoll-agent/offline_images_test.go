package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/personaldir"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// Stage a signed archive as the installer would. The disk is synthetic:
// this exercises the agent's checks and storage, not QCOW2 inspection.
func stageOfflineImage(t *testing.T, dir, publisher string, key ed25519.PrivateKey, parent *isletfile.Manifest) isletfile.Manifest {
	t.Helper()
	body := strings.Repeat(publisher, 64<<10)
	raw, _, print := imageFile(t, body, func(m map[string]any) {
		m["publisher"] = map[string]any{"id": publisher, "islet": "internet"}
		if parent != nil {
			m["format"] = isletfile.Format
			m["from"] = &isletfile.Parent{Name: parent.Name, Version: parent.Version, SHA256: parent.Disk.SHA256, Capacity: parent.Disk.Capacity}
		}
	})
	m, err := isletfile.ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err := isletfile.Write(&archive, raw, isletfile.Sign(raw, key), strings.NewReader(body), m.Disk.Size); err != nil {
		t.Fatal(err)
	}
	part := catalog.Part{URLs: []string{"internet.atoll"}, Size: int64(archive.Len()), SHA256: fmt.Sprintf("%x", sha256.Sum256(archive.Bytes()))}
	item := catalog.Item{ID: "internet", Islet: m.Publisher.Islet, Name: m.Name, Version: m.Version, System: m.System, Architecture: m.Architecture, Disk: print, From: m.From, Size: part.Size, SHA256: part.SHA256, Parts: []catalog.Part{part}}
	index, err := json.Marshal(catalog.Catalog{Format: catalog.Format, Name: "Test", Publisher: publisher, Generated: time.Now(), Items: []catalog.Item{item}})
	if err != nil {
		t.Fatal(err)
	}
	writeKept(t, filepath.Join(dir, catalog.File), string(index))
	writeKept(t, filepath.Join(dir, catalog.SignatureFile), string(catalog.Sign(index, key)))
	writeKept(t, filepath.Join(dir, "internet.atoll"), archive.String())
	return m
}

// Read only through the agent's per-person view, as the UI would.
func offlineImageRequest(t *testing.T, k *keptCatalogs, keys []isletfile.Key, folder string) *agentv1.Request {
	t.Helper()
	read := func(name string) []byte {
		var data []byte
		for {
			r := k.read(keptRead(folder+"/"+name, uint64(len(data)), maxIsletPart))
			if r.Error != "" {
				t.Fatal(name, r.Error)
			}
			data = append(data, r.UsbData...)
			if len(r.UsbData) < maxIsletPart {
				return data
			}
		}
	}
	proof := &agentv1.SignedCatalog{Catalog: read(catalog.File), Signature: read(catalog.SignatureFile)}
	index, err := catalog.Parse(proof.Catalog, proof.Signature, keys)
	if err != nil {
		t.Fatal(err)
	}
	data := read("internet.atoll")
	if fmt.Sprintf("%x", sha256.Sum256(data)) != index.Items[0].SHA256 {
		t.Fatal("wrong archive")
	}
	f, err := isletfile.Open(bytes.NewReader(data), keys)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := io.ReadAll(f.Disk())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Finish(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "disk.qcow2")
	if err := os.WriteFile(path, disk, 0600); err != nil {
		t.Fatal(err)
	}
	return &agentv1.Request{Action: agentv1.Action_ACTION_KEEP_ISLET_IMAGE, IsletManifest: f.Raw, IsletSignature: f.Signature, IsletDiskPath: path, IsletCatalogs: []*agentv1.SignedCatalog{proof}}
}

func TestOfflineImagesAcrossLockAndPeople(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, orgKey, _ := ed25519.GenerateKey(nil)
	pub, privateKey, _ := ed25519.GenerateKey(nil)
	org := organizationOf("atelier", orgKey)
	who := "p1"
	person := func() string { return who }
	served := servedCatalogs{person: person, policy: givenPolicies(pub)}
	kept := &keptCatalogs{dir: t.TempDir(), organization: func() policy.Organization { return org }, given: served.given}
	s, _, _ := testIslets(t, true)
	s.images, s.session, s.person = t.TempDir(), os.Getuid(), person
	s.keys = func() []isletfile.Key { return trustedKeys(catalogtrust.File{}, org, served.given()) }
	s.commonKeys = func() []isletfile.Key { return commonCatalogKeys(org) }
	state := &agentv1.VaultState{Available: true, Exists: true, Open: true}
	space := newPersonalSpace(s.session, person, func(context.Context) *agentv1.VaultState { return state })
	space.vaults, space.clear = t.TempDir(), t.TempDir()
	for _, id := range []string{"p1", "p2"} {
		if err := os.Mkdir(filepath.Join(space.vaults, id), 0700); err != nil {
			t.Fatal(err)
		}
	}
	space.follow(ctx)
	defer func() { state.Open = false; space.follow(context.Background()) }()
	s.privateSpace = space.referenceSpace
	images := func(id string) string { return filepath.Join(space.vaults, id, "islets", "references", "images") }
	station := newStationLock(nil, nil, nil)
	station.after = (&fakeTimers{}).after
	prep := stationPreparation{station: station, person: person, stopCopies: s.keeper.StopPerson, setPaused: space.SetPaused}
	s.keeper.accept = func(owner string) bool { return owner == person() && !station.Locked() }

	parent := stageOfflineImage(t, filepath.Join(kept.dir, "00"), "atelier", orgKey, nil)
	child := stageOfflineImage(t, filepath.Join(kept.dir, "01"), "prive", privateKey, &parent)
	base, layer := parent.Disk.SHA256, child.Disk.SHA256
	common := offlineImageRequest(t, kept, s.keys(), "0")
	private := offlineImageRequest(t, kept, s.keys(), "1")
	keep := func(r *agentv1.Request) {
		t.Helper()
		changed := make(chan struct{}, 1)
		s.keeper.changed = func() {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
		for {
			result, err := s.keepImage(r)
			if err != nil {
				t.Fatal(err)
			}
			if result.Finished {
				if result.Error != "" {
					t.Fatal(result.Error)
				}
				return
			}
			select {
			case <-changed:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	keep(common)
	if !isletimages.Has(s.images, base) {
		t.Fatal("missing common base")
	}

	// Block the first progress notification until StopPerson has actually
	// cancelled this copy. No sleep or dependency on disk speed.
	started, cancelled := make(chan struct{}), make(chan struct{})
	var first sync.Once
	s.keeper.changed = func() {
		first.Do(func() {
			close(started)
			select {
			case <-cancelled:
			case <-ctx.Done():
			}
		})
	}
	if result, err := s.keepImage(private); err != nil || result.Finished {
		t.Fatal(result, err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var interrupted *keepJob
	s.keeper.mu.Lock()
	for _, job := range s.keeper.jobs {
		if job.owner == "p1" && job.done > 0 && job.done < job.total {
			interrupted = job
			stop := job.cancel
			job.cancel = func() { stop(); close(cancelled) }
		}
	}
	s.keeper.mu.Unlock()
	if interrupted == nil {
		t.Fatal("expected a copy in progress")
	}
	station.Lock()
	if err := prep.prepare(ctx); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(interrupted.err, context.Canceled) {
		t.Fatalf("lock should cancel the copy: %v", interrupted.err)
	}
	if _, err := s.keepImage(private); !errors.Is(err, personaldir.ErrPaused) {
		t.Fatalf("locked copy: %v", err)
	}
	entries, err := os.ReadDir(images("p1"))
	if err != nil || len(entries) != 1 || !isletimages.Linked(images("p1"), s.images, base) {
		t.Fatalf("partial copy left behind: %v %v", entries, err)
	}
	if err := station.Unlock(ctx, &vaults{known: true, state: &vaultv1.Response{}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := prep.prepare(ctx); err != nil {
		t.Fatal(err)
	}
	keep(offlineImageRequest(t, kept, s.keys(), "1"))
	chain, err := isletimages.Chain(images("p1"), s.images, layer)
	if err != nil || len(chain) != 1 || chain[0] != base || !isletimages.Has(images("p1"), layer) || isletimages.Has(s.images, layer) {
		t.Fatal(chain, err)
	}

	// Change people and try the original request too, not only the listing.
	state.Open = false
	space.follow(ctx)
	if _, err := s.keepImage(private); !errors.Is(err, personaldir.ErrClosed) {
		t.Fatalf("closed vault: %v", err)
	}
	who = "p2"
	state.Open = true
	space.follow(ctx)
	keep(offlineImageRequest(t, kept, s.keys(), "0"))
	for _, file := range []string{catalog.File, installmedia.KeptAvailability, "internet.atoll"} {
		if r := kept.read(keptRead("1/"+file, 0, maxIsletPart)); r.Error == "" || len(r.UsbData) != 0 {
			t.Fatal("private file exposed", file)
		}
	}
	if _, err := s.keepImage(private); err == nil {
		t.Fatal("private request reused by second person")
	}
	if isletimages.Has(images("p2"), layer) || isletimages.Has(images("p2"), base) || !isletimages.Has(s.images, base) {
		t.Fatal("wrong placement for second person")
	}
}

// The inventory must come from the agent, not a file on the medium.
// Missing parts of a partially present archive must not hide damage.
func TestKeptAvailability(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	k := &keptCatalogs{dir: t.TempDir(), organization: func() policy.Organization { return organizationOf("atelier", key) }}
	stageOfflineImage(t, k.dir, "atelier", key, nil)
	raw, err := os.ReadFile(filepath.Join(k.dir, catalog.File))
	if err != nil {
		t.Fatal(err)
	}
	var c catalog.Catalog
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	missing := c.Items[0]
	missing.ID = "absent"
	missing.Parts = []catalog.Part{{Size: missing.Size, SHA256: missing.SHA256, URLs: []string{"missing.atoll"}}}
	partial := missing
	partial.ID = "partial"
	partial.Parts = []catalog.Part{{Size: 1, SHA256: missing.SHA256, URLs: []string{"partial.atoll.0"}}, {Size: missing.Size - 1, SHA256: missing.SHA256, URLs: []string{"partial.atoll.1"}}}
	c.Items = append(c.Items, missing, partial)
	raw, err = json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	writeKept(t, filepath.Join(k.dir, catalog.File), string(raw))
	writeKept(t, filepath.Join(k.dir, catalog.SignatureFile), string(catalog.Sign(raw, key)))
	writeKept(t, filepath.Join(k.dir, "partial.atoll.1"), "damaged")
	writeKept(t, filepath.Join(k.dir, installmedia.KeptAvailability), "ignore")
	hash := sha256.Sum256(raw)
	path := "0/" + installmedia.KeptAvailability
	r := k.read(keptRead(path, 0, maxIsletPart))
	if r.Error != "" || !bytes.Equal(r.UsbData, append(hash[:], 1, 0, 1)) {
		t.Fatal(r)
	}
	if b := k.read(keptRead(path, sha256.Size+1, 1)).UsbData; !bytes.Equal(b, []byte{0}) {
		t.Fatal(b)
	}
	k.organization = func() policy.Organization { return policy.Organization{} }
	if r := k.read(keptRead(path, 0, maxIsletPart)); r.Error == "" || len(r.UsbData) != 0 {
		t.Fatal("inventory exposed after withdrawal")
	}
}
