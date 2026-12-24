package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/contracts/catalog"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
)

// imageFile writes a disk and gives the manifest that names it, from
// testManifest, changed by change.
func imageFile(t *testing.T, content string, change func(m map[string]any)) (manifest []byte, path, print string) {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	print = hex.EncodeToString(sum[:])
	var m map[string]any
	if err := json.Unmarshal(testManifest, &m); err != nil {
		t.Fatal(err)
	}
	m["disk"] = map[string]any{"size": len(content), "capacity": 1073741824, "sha256": print}
	if change != nil {
		change(m)
	}
	manifest, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "disk.qcow2")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return manifest, path, print
}

// What is kept in the images common to the people: an image signed by a
// trusted key; an unsigned one only where adding an islet is allowed or an
// islet stands on it; a layer only once the islet it is over is, kept as
// an islet like any other (ARCHITECTURE.md 12.9).
func TestKeepIsletImage(t *testing.T) {
	ctx := context.Background()
	s, _, _ := testIslets(t, false)
	dir := t.TempDir()
	s.images, s.session = filepath.Join(dir, "images"), os.Getuid()
	space := t.TempDir()
	s.privateSpace = func(string) (string, error) { return space, nil }
	ownImages := filepath.Join(space, "islets", "references", "images")
	public, key, _ := ed25519.GenerateKey(nil)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	// The copy runs on its own: asked again until finished.
	keep := func(manifest, signature []byte, path string) string {
		for range 500 {
			r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_KEEP_ISLET_IMAGE, IsletManifest: manifest, IsletSignature: signature, IsletDiskPath: path})
			switch {
			case r.Error != "":
				return r.Error
			case r.IsletImageKeep.GetFinished():
				return r.IsletImageKeep.Error
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("copy never finished")
		return ""
	}

	signed, path, print := imageFile(t, "signed", nil)
	if e := keep(signed, isletfile.Sign(signed, key), path); e != "" || !isletimages.Has(ownImages, print) {
		t.Fatalf("signed image: %q", e)
	}
	unsigned, path, print := imageFile(t, "unsigned", nil)
	if e := keep(unsigned, nil, path); e == "" || isletimages.Has(ownImages, print) {
		t.Fatal("unsigned image kept, adding an islet not allowed")
	}
	// Once an islet of this computer stands on it.
	s.allowed = func() bool { return true }
	if _, err := s.add(ctx, unsigned, nil, ""); err != nil {
		t.Fatal(err)
	}
	s.allowed = func() bool { return false }
	if e := keep(unsigned, nil, path); e != "" || !isletimages.Has(ownImages, print) {
		t.Fatalf("image of an islet here: %q", e)
	}
	// Kept as given, signed by a key it does not hold: refused.
	_, other, _ := ed25519.GenerateKey(nil)
	forged, path, print := imageFile(t, "forged", nil)
	if e := keep(forged, isletfile.Sign(forged, other), path); e == "" || isletimages.Has(ownImages, print) {
		t.Fatal("image signed by an unknown key kept")
	}

	parent, parentPath, parentPrint := imageFile(t, "parent", func(m map[string]any) {
		m["publisher"] = map[string]any{"id": "osixia", "islet": "debian"}
	})
	layer, layerPath, layerPrint := imageFile(t, "layer", func(m map[string]any) {
		m["format"] = isletfile.Format
		m["from"] = map[string]any{"name": "Debian", "version": "1", "sha256": parentPrint, "capacity": 1073741824}
	})
	if e := keep(layer, isletfile.Sign(layer, key), layerPath); e == "" || isletimages.Has(ownImages, layerPrint) {
		t.Fatal("layer kept before the islet it is over")
	}
	if e := keep(parent, isletfile.Sign(parent, key), parentPath); e != "" || !isletimages.Has(ownImages, parentPrint) {
		t.Fatalf("parent: %q", e)
	}
	if e := keep(layer, isletfile.Sign(layer, key), layerPath); e != "" || !isletimages.Has(ownImages, layerPrint) {
		t.Fatalf("layer over its parent: %q", e)
	}
	// A layer over the layer: the chain read from the manifests kept.
	upper, upperPath, upperPrint := imageFile(t, "upper", func(m map[string]any) {
		m["format"] = isletfile.Format
		m["from"] = map[string]any{"name": "Layer", "version": "1", "sha256": layerPrint, "capacity": 1073741824}
	})
	if e := keep(upper, isletfile.Sign(upper, key), upperPath); e != "" || !isletimages.Has(ownImages, upperPrint) {
		t.Fatalf("layer over a layer: %q", e)
	}
	if chain, err := isletimages.Chain(ownImages, s.images, upperPrint); err != nil || len(chain) != 2 || chain[0] != layerPrint || chain[1] != parentPrint {
		t.Fatalf("chain %v, %v", chain, err)
	}
}

func TestRevokedSignerRefusedAtAdmission(t *testing.T) {
	s, _, _ := testIslets(t, true)
	public, key, _ := ed25519.GenerateKey(nil)
	s.revokedKeys = func() []string { return []string{hex.EncodeToString(public)} }
	raw, _, _ := imageFile(t, "new", nil)
	sig := isletfile.Sign(raw, key)
	if _, err := s.add(t.Context(), raw, sig, ""); !errors.Is(err, isletfile.ErrRevoked) {
		t.Fatalf("revoked file: %v", err)
	}
	if _, err := s.keepImage(&agentv1.Request{IsletManifest: raw, IsletSignature: sig}); !errors.Is(err, isletfile.ErrRevoked) {
		t.Fatalf("revoked file kept: %v", err)
	}
	m, err := isletfile.ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	proof := &agentv1.SignedCatalog{Signature: catalog.Sign(nil, key)}
	if _, _, err := s.imageStorage(m, []*agentv1.SignedCatalog{proof}); !errors.Is(err, isletfile.ErrRevoked) {
		t.Fatalf("revoked catalog: %v", err)
	}
	_, unknown, _ := ed25519.GenerateKey(nil)
	for _, signature := range [][]byte{nil, isletfile.Sign(raw, unknown)} {
		if _, err := s.add(t.Context(), raw, signature, ""); err != nil {
			t.Fatalf("unverified file allowed by policy: %v", err)
		}
	}
}

func TestRevocationOfStoredAncestorBlocksOnlyNewInstances(t *testing.T) {
	s, _, _ := testIslets(t, true)
	s.images = t.TempDir()
	space := t.TempDir()
	private := filepath.Join(space, "islets", "references", "images")
	s.privateSpace = func(string) (string, error) { return space, nil }
	public, key, _ := ed25519.GenerateKey(nil)
	root, _, base := imageFile(t, "root", nil)
	putImage(t, s.images, root, base, false)
	if err := os.WriteFile(filepath.Join(s.images, base, "manifest.sig"), isletfile.Sign(root, key), 0444); err != nil {
		t.Fatal(err)
	}
	layer := func(content, parent string) ([]byte, string) {
		t.Helper()
		raw, _, print := imageFile(t, content, func(m map[string]any) {
			m["from"] = map[string]any{"name": "Internet", "version": "1", "sha256": parent, "capacity": 1073741824}
		})
		putImage(t, private, raw, print, false)
		return raw, print
	}
	_, mid := layer("middle", base)
	top, print := layer("upper", mid)
	if err := os.Symlink(filepath.Join(s.images, base), filepath.Join(private, base)); err != nil {
		t.Fatal(err)
	}
	id, err := s.add(t.Context(), top, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	s.revokedKeys = func() []string { return []string{hex.EncodeToString(public)} }
	for _, raw := range [][]byte{root, top} {
		if _, err := s.add(t.Context(), raw, nil, ""); !errors.Is(err, isletfile.ErrRevoked) {
			t.Fatalf("stored signature bypassed: %v", err)
		}
	}
	if _, err := s.keepImage(&agentv1.Request{IsletManifest: top}); !errors.Is(err, isletfile.ErrRevoked) {
		t.Fatalf("already kept layer bypassed revocation: %v", err)
	}
	if _, ok := s.entry(id); !ok || !isletimages.Has(private, print) {
		t.Fatal("revocation removed an installed islet")
	}
}

func TestFrozenInstanceRechecksSignerAtDefinition(t *testing.T) {
	dir := t.TempDir()
	public, key, _ := ed25519.GenerateKey(nil)
	raw, _, base := imageFile(t, "base", nil)
	putImage(t, dir, raw, base, false)
	_, disk, frozen := imageFile(t, "frozen", nil)
	meta, err := json.Marshal(map[string]string{"parent": base})
	if err != nil {
		t.Fatal(err)
	}
	if err := isletimages.KeepFrozen(t.Context(), dir, frozen, int64(len("frozen")), raw, isletfile.Sign(raw, key), meta, disk, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	if err := checkNewInstance(dir, base, dir, frozen, nil); err != nil {
		t.Fatal(err)
	}
	if err := checkNewInstance(dir, base, dir, frozen, []string{hex.EncodeToString(public)}); !errors.Is(err, isletfile.ErrRevoked) {
		t.Fatalf("frozen signature ignored: %v", err)
	}
}

// A copy runs once, whatever the times it is asked, tells its progress, and
// its end once; one kept already is not copied again.
func TestImageKeeper(t *testing.T) {
	changes := make(chan struct{}, 100)
	k := imageKeeper{changed: func() { changes <- struct{}{} }}
	dir := t.TempDir()
	print := strings.Repeat("ab", 32)
	release := make(chan struct{})
	copies := 0
	copy := func(progress func(int64)) error {
		copies++
		progress(5)
		<-release
		return errors.New("refused")
	}
	if s := k.keep(dir, print, 10, copy); s.Finished || s.Total != 10 {
		t.Fatalf("started %+v", s)
	}
	<-changes
	if s := k.keep(dir, print, 10, copy); s.Finished || s.Done != 5 {
		t.Fatalf("running %+v", s)
	}
	close(release)
	<-changes
	if s := k.keep(dir, print, 10, copy); !s.Finished || s.Error != "Cet îlot n’a pas pu être ajouté. Réessayez." {
		t.Fatalf("finished %+v", s)
	}
	if copies != 1 {
		t.Fatalf("%d copies", copies)
	}
	// Told once: asked again, it starts again.
	release = make(chan struct{})
	close(release)
	if s := k.keep(dir, print, 10, copy); s.Finished {
		t.Fatalf("not started again %+v", s)
	}
	<-changes
	<-changes
	k.keep(dir, print, 10, copy)
	if err := os.MkdirAll(filepath.Join(dir, print), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, print, "reference.qcow2"), nil, 0o444); err != nil {
		t.Fatal(err)
	}
	if s := k.keep(dir, print, 10, func(func(int64)) error { t.Fatal("copied again"); return nil }); !s.Finished || s.Error != "" {
		t.Fatalf("kept %+v", s)
	}
}

// putImage keeps in dir the image of manifest, of print.
func putImage(t *testing.T, dir string, manifest []byte, print string, portable bool) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, print), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"reference.qcow2": nil, "manifest.json": manifest}
	if portable {
		files["portable"] = nil
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, print, name), data, 0o444); err != nil {
			t.Fatal(err)
		}
	}
}

// Immutable images remain even when no instance refers to them; what a
// layer stands on, down its chain, while it is used.
func TestPruneImages(t *testing.T) {
	ctx := context.Background()
	s, _, _ := testIslets(t, true)
	dir := t.TempDir()
	s.images = filepath.Join(dir, "images")
	put := func(manifest []byte, print string) { putImage(t, s.images, manifest, print, false) }
	root, _, base := imageFile(t, "root", nil)
	middle, _, mid := imageFile(t, "middle", func(m map[string]any) {
		m["format"] = isletfile.Format
		m["from"] = map[string]any{"name": "Root", "version": "1", "sha256": base, "capacity": 1073741824}
	})
	layer, _, image := imageFile(t, "layer", func(m map[string]any) {
		m["format"] = isletfile.Format
		m["from"] = map[string]any{"name": "Middle", "version": "1", "sha256": mid, "capacity": 1073741824}
	})
	spare, _, unused := imageFile(t, "unused", nil)
	put(root, base)
	put(middle, mid)
	put(layer, image)
	put(spare, unused)
	id, err := s.add(ctx, layer, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	s.pruneImages()
	if !isletimages.Has(s.images, image) || !isletimages.Has(s.images, base) || !isletimages.Has(s.images, unused) {
		t.Fatal("pruned wrong")
	}
	// Released while an islet stands on it: kept; an image no islet left
	// stays; one an islet left for another version goes (ARCHITECTURE.md
	// 11.2.1).
	s.releaseImages(image, mid, base)
	if !isletimages.Has(s.images, image) || !isletimages.Has(s.images, mid) || !isletimages.Has(s.images, base) {
		t.Fatal("released image removed while an islet stands on it")
	}
	gone, _, left := imageFile(t, "left", nil)
	put(gone, left)
	s.releaseImages(left)
	if isletimages.Has(s.images, left) || !isletimages.Has(s.images, unused) {
		t.Fatal("released wrong")
	}
	call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	if r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_ISLET, Environment: id}); r.Error != "" {
		t.Fatal(r.Error)
	}
	if !isletimages.Has(s.images, image) || !isletimages.Has(s.images, base) {
		t.Fatal("immutable image removed with its last instance")
	}
	// An islet of before, its image unknown. The unused reference is already retained.
	if _, err := s.trusted.Add(envlist.Identity{Person: "p1"}, nil); err != nil {
		t.Fatal(err)
	}
	s.pruneImages()
	if !isletimages.Has(s.images, unused) {
		t.Fatal("image removed while an islet's is unknown")
	}
}

func TestPruneRetainsPreloadedImageAndParentUntilNoImportUsesThem(t *testing.T) {
	s, _, _ := testIslets(t, true)
	dir := t.TempDir()
	s.images = filepath.Join(dir, "images")
	root, _, base := imageFile(t, "root", nil)
	layer, _, image := imageFile(t, "preloaded", func(m map[string]any) {
		m["format"] = isletfile.Format
		m["from"] = map[string]any{"name": "Root", "version": "1", "sha256": base, "capacity": 1073741824}
	})
	putImage(t, s.images, root, base, true)
	putImage(t, s.images, layer, image, true)
	initial := map[string]bool{}
	s.initialImages = func(use func(map[string]bool)) { use(initial) }
	finish := s.beginImageImport()
	s.pruneImages()
	kept := func() bool { return isletimages.Has(s.images, image) && isletimages.Has(s.images, base) }
	if !kept() {
		t.Fatal("pruned preloaded files while import was preparing")
	}
	initial[image] = true
	finish()
	if !kept() {
		t.Fatal("pruned files still referenced by an imported policy")
	}
	delete(initial, image)
	s.pruneImages()
	if isletimages.Has(s.images, image) || isletimages.Has(s.images, base) {
		t.Fatal("unused preloaded image or its parent still pinned")
	}
}
