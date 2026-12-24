package islets

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
)

// layerOver makes the manifest of a layer named name over parent, its disk
// disk.
func layerOver(parent isletfile.Manifest, name string, disk []byte) isletfile.Manifest {
	sum := sha256.Sum256(disk)
	m := testManifest()
	m.Name = name
	m.Disk.Size, m.Disk.SHA256 = int64(len(disk)), hex.EncodeToString(sum[:])
	m.From = &isletfile.Parent{Name: parent.Name, Version: parent.Version, SHA256: parent.Disk.SHA256, Capacity: parent.Disk.Capacity}
	return m
}

// An islet over another needs it first, kept without adding it when asked,
// as Docker pulls the layers under an image; each layer is inspected for
// its parent, and the parent stays for osixia-atoll-agent to remove.
func TestParentAndLayers(t *testing.T) {
	s, _ := newStore(t)
	var parents []string
	s.inspectLayer = func(_ context.Context, _ string, _ int64, parent string) error {
		parents = append(parents, parent)
		return nil
	}
	ctx := context.Background()
	debian := testManifest()
	debian.Name = "Debian"
	middleDisk := []byte("middle")
	middle := layerOver(debian, "Bureau", middleDisk)
	perso := layerOver(middle, "Perso", []byte("perso"))

	var missing ErrNoParent
	if _, err := s.Import(ctx, bytes.NewReader(file(t, middle, middleDisk, nil)), nothing); !errors.As(err, &missing) || !strings.Contains(err.Error(), "Debian") {
		t.Fatalf("layer without its parent: %v", err)
	}
	if _, err := s.ImportAs(ctx, bytes.NewReader(file(t, debian, testDisk, nil)), nil, As{ParentOnly: true}, nothing); !errors.Is(err, ErrParentKept) {
		t.Fatalf("parent: %v", err)
	}
	if len(s.List()) != 0 || !s.HasParent(*middle.From) {
		t.Fatalf("parent only became an islet, or was not kept: %v", s.List())
	}
	if info, err := os.Stat(s.ParentPath(debian.Disk.SHA256)); err != nil || info.Mode().Perm() != 0o444 || !strings.HasPrefix(s.ParentPath(debian.Disk.SHA256), s.ImagesDir) {
		t.Fatalf("parent disk %v %v", info, err)
	}
	// Kept again: nothing to do.
	if _, err := s.ImportAs(ctx, bytes.NewReader(file(t, debian, testDisk, nil)), nil, As{ParentOnly: true}, nothing); !errors.Is(err, ErrParentKept) {
		t.Fatalf("parent again: %v", err)
	}
	// A layer over a layer.
	if _, err := s.ImportAs(ctx, bytes.NewReader(file(t, middle, middleDisk, nil)), nil, As{ParentOnly: true}, nothing); !errors.Is(err, ErrParentKept) {
		t.Fatalf("middle: %v", err)
	}
	r, err := s.Import(ctx, bytes.NewReader(file(t, perso, []byte("perso"), nil)), nothing)
	if err != nil || r.Parent != middle.Disk.SHA256 || len(parents) != 2 || parents[1] != middle.Disk.SHA256 {
		t.Fatalf("layer: %v %+v %v", err, r, parents)
	}
	if got := s.SharedBaseBytes(r.ID); got == nil {
		t.Fatal("the chain under it not measured")
	}
	// The islet it starts from is an islet as any other.
	if d, err := s.Import(ctx, bytes.NewReader(file(t, debian, testDisk, nil)), nothing); err != nil || d.Parent != "" {
		t.Fatalf("parent as an islet: %v %+v", err, d)
	}
	// Common to the people: osixia-atoll-agent removes it, not the interface.
	if err := s.Remove(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if !s.HasParent(*perso.From) {
		t.Fatal("common parent removed here")
	}
}

// A real layer: its parent, named beside it as Atoll keeps images, is
// neither followed nor read; any other parent is refused.
func TestInspectRealLayer(t *testing.T) {
	if _, err := exec.LookPath(qemuImg); err != nil {
		t.Skip("no qemu-img")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		if out, err := exec.Command(qemuImg, args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	whole := filepath.Join(dir, "whole.qcow2")
	run("create", "-q", "-f", "qcow2", whole, "1048576")
	print := strings.Repeat("ab", 32)
	layer := filepath.Join(dir, "layer.qcow2")
	run("create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", isletfile.LayerParent(print), "-u", layer, "1048576")
	ctx := context.Background()
	if err := InspectLayer(ctx, layer, 1048576, print); err != nil {
		t.Fatalf("layer: %v", err)
	}
	if err := InspectLayer(ctx, layer, 1048576, strings.Repeat("cd", 32)); err == nil {
		t.Fatal("a layer over another parent taken")
	}
	if err := InspectLayer(ctx, whole, 1048576, print); err == nil {
		t.Fatal("a disk whole taken as a layer")
	}
	elsewhere := filepath.Join(dir, "elsewhere.qcow2")
	run("create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", "/etc/shadow-or-anything", "-u", elsewhere, "1048576")
	if err := InspectLayer(ctx, elsewhere, 1048576, print); err == nil {
		t.Fatal("a layer naming another parent taken")
	}
}

func TestSharedBaseBytes(t *testing.T) {
	s := &Store{Dir: t.TempDir(), ImagesDir: t.TempDir(), records: []Record{{ID: "islet-1"}, {ID: "islet-2", Parent: strings.Repeat("a", 64)}, {ID: "islet-3", Parent: "../../other"}}}
	if got := s.SharedBaseBytes("islet-1"); got == nil || *got != 0 {
		t.Fatal("whole islet should have nothing shared")
	}
	if s.SharedBaseBytes("unknown") != nil || s.SharedBaseBytes("islet-2") != nil || s.SharedBaseBytes("islet-3") != nil {
		t.Fatal("unknown, missing or invalid parent reported as a size")
	}
}

// The islet a layer starts from, kept without being added, is one more
// islet of it from a catalog, nothing downloaded: only that very release,
// by its manifest signed by a key trusted now.
func TestReleaseKeptUnderLayer(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	sign := func(raw []byte) []byte {
		id := isletfile.KeyID(public)
		return append(id[:], ed25519.Sign(private, append([]byte("osixia-atoll-islet-manifest-v1\x00"), raw...))...)
	}
	s, _ := newStore(t)
	trusted := true
	s.Keys = func() []isletfile.Key {
		if !trusted {
			return nil
		}
		return []isletfile.Key{{Publisher: "osixia", Public: public}}
	}
	s.inspectLayer = func(context.Context, string, int64, string) error { return nil }
	n := 0
	s.Reserve = func(context.Context, []byte, []byte, string) (string, error) {
		n++
		return fmt.Sprintf("islet-%08d", n), nil
	}
	ctx := context.Background()
	debian := testManifest()
	debian.Name = "Debian"
	debian.Publisher = &isletfile.Publisher{ID: "osixia", Islet: "debian"}
	persoDisk := []byte("perso")
	debian.Wishes.NoRemoval = true
	perso := layerOver(debian, "Perso", persoDisk)
	perso.Publisher = &isletfile.Publisher{ID: "osixia", Islet: "perso"}
	if _, err := s.ImportAs(ctx, bytes.NewReader(file(t, debian, testDisk, sign)), nil, As{ParentOnly: true}, nothing); !errors.Is(err, ErrParentKept) {
		t.Fatalf("parent: %v", err)
	}
	p, err := s.Import(ctx, bytes.NewReader(file(t, perso, persoDisk, sign)), nothing)
	if err != nil {
		t.Fatal(err)
	}
	if !s.HasRelease("osixia", "debian", "1") {
		t.Fatal("the image under Perso not found")
	}
	if s.HasRelease("osixia", "debian", "2") || s.HasRelease("other", "debian", "1") || s.HasRelease("osixia", "ubuntu", "1") {
		t.Fatal("another release taken for the one kept")
	}
	// What the image itself forbids, whatever the catalog says.
	if l := s.ReleaseLimits("osixia", "debian", "1"); l != (isletfile.Limits{NoRemoval: true}) {
		t.Fatalf("limits of the image kept: %+v", l)
	}
	trusted = false
	if s.HasRelease("osixia", "debian", "1") {
		t.Fatal("an image whose key is no longer trusted taken")
	}
	trusted = true
	d, err := s.InstanceOfRelease(ctx, "osixia", "debian", "1", "")
	if err != nil || d.Image != debian.Disk.SHA256 || d.Parent != "" || d.PublisherIslet != "debian" || d.KeyID == "" || d.Name != "Debian" {
		t.Fatalf("debian: %+v, %v", d, err)
	}
	// Perso gone, Debian stands on its own image, still kept.
	if err := s.Remove(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if !s.HasRelease("osixia", "debian", "1") || !s.HasParent(*perso.From) {
		t.Fatal("debian lost with perso")
	}
}

// An islet made again from the image an export names stands on a chain whose
// every image not signed is inspected, its parents as much as its own.
func TestInstanceOfHashInspectsTheChain(t *testing.T) {
	s, _ := newStore(t)
	s.Unverified = func() bool { return true }
	var asked []string
	refused := ""
	record := func(path string) error {
		asked = append(asked, filepath.Base(filepath.Dir(path)))
		if filepath.Base(filepath.Dir(path)) == refused {
			return errors.New("an external data file")
		}
		return nil
	}
	s.inspect = func(_ context.Context, path string, _ int64) error { return record(path) }
	s.inspectLayer = func(_ context.Context, path string, _ int64, _ string) error { return record(path) }
	public, key, _ := ed25519.GenerateKey(nil)
	s.Keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	keep := func(m isletfile.Manifest, disk []byte, signed bool) string {
		t.Helper()
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		var signature []byte
		if signed {
			signature = isletfile.Sign(raw, key)
		}
		path := filepath.Join(t.TempDir(), "disk")
		if err := os.WriteFile(path, disk, 0600); err != nil {
			t.Fatal(err)
		}
		if err := keepAsAgent(s, raw, signature, path); err != nil {
			t.Fatal(err)
		}
		return m.Disk.SHA256
	}
	base := testManifest()
	signed := layerOver(base, "Bureau", []byte("signed"))
	signed.Publisher = &isletfile.Publisher{ID: "osixia", Islet: "bureau"}
	top := layerOver(signed, "Travail", []byte("top"))
	below, middle, above := keep(base, testDisk, false), keep(signed, []byte("signed"), true), keep(top, []byte("top"), false)

	refused = below
	if _, err := s.InstanceOfHash(t.Context(), above, "", "", As{}); !errors.Is(err, ErrRefused) {
		t.Fatalf("an islet on a parent refused: %v", err)
	}
	if _, err := s.InstanceOfHash(t.Context(), middle, "osixia", "bureau", As{}); !errors.Is(err, ErrRefused) {
		t.Fatalf("a signed islet on a parent refused: %v", err)
	}
	refused, asked = "", nil
	if _, err := s.InstanceOfHash(t.Context(), above, "", "", As{}); err != nil {
		t.Fatal(err)
	}
	// The one signed keeps its way.
	if strings.Join(asked, " ") != above+" "+below {
		t.Fatalf("inspected %v", asked)
	}
}
