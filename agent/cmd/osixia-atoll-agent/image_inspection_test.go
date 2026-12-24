package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/isletimages"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/diskimage"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
)

// imagesAccepted answers for osixia-atoll-vault in the tests whose disks are
// not real ones.
func imagesAccepted(context.Context, *vaultv1.Request) (*vaultv1.Response, error) {
	return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}, nil
}

// realInspection inspects as osixia-atoll-vault does, the images recorded in
// the order asked.
func realInspection(t *testing.T, asked *[]string) func(context.Context, *vaultv1.Request) (*vaultv1.Response, error) {
	return func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		i := r.ImageInspection
		if r.Operation != vaultv1.Operation_OPERATION_INSPECT_IMAGE || r.Person != "p1" {
			t.Errorf("asked %v", r)
		}
		*asked = append(*asked, i.Path)
		f, err := os.Open(i.Path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if err := (diskimage.Tools{}).InspectReference(ctx, f, i.Capacity, i.Backing); err != nil {
			t.Log(err)
			return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}, nil
		}
		return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}, nil
	}
}

// diskOf makes a real image of 1 MiB over parent, empty for none, with an
// external data file or not, and its manifest.
func diskOf(t *testing.T, name, parent string, external bool) (raw []byte, path, print string) {
	t.Helper()
	const capacity = 1 << 20
	dir := t.TempDir()
	path = filepath.Join(dir, "disk.qcow2")
	args := []string{"create", "-q", "-f", "qcow2"}
	if parent != "" {
		args = append(args, "-F", "qcow2", "-b", isletfile.LayerParent(parent), "-u")
	}
	if external {
		args = append(args, "-o", "data_file="+filepath.Join(dir, "private")+",data_file_raw=on")
	}
	if out, err := exec.Command("/usr/bin/qemu-img", append(args, path, "1M")...).CombinedOutput(); err != nil {
		t.Fatalf("qemu-img: %v: %s", err, out)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	print = hex.EncodeToString(sum[:])
	raw, _, _ = imageFile(t, name, func(m map[string]any) {
		m["disk"] = map[string]any{"size": len(b), "capacity": capacity, "sha256": print}
		if parent != "" {
			m["from"] = map[string]any{"name": "Debian", "version": "1", "sha256": parent, "capacity": capacity}
		}
	})
	return raw, path, print
}

// Every image nobody trusted signed is inspected before it is kept, and the
// one an islet stands on as much as its own: the parent of a layer names a
// file of its own choice as well as the layer does.
func TestUnsignedChainInspected(t *testing.T) {
	if _, err := os.Stat("/usr/bin/qemu-img"); err != nil {
		t.Skip("qemu-img unavailable")
	}
	s, _, _ := testIslets(t, true)
	s.images, s.session = filepath.Join(t.TempDir(), "images"), os.Getuid()
	space := t.TempDir()
	s.privateSpace = func(string) (string, error) { return space, nil }
	private := filepath.Join(space, "islets", "references", "images")
	public, key, _ := ed25519.GenerateKey(nil)
	keys := []isletfile.Key{{Publisher: "osixia", Public: public}}
	s.keys = func() []isletfile.Key { return keys }
	var asked []string
	s.callVault = realInspection(t, &asked)
	keep := func(raw, signature []byte, path string) string {
		t.Helper()
		for range 2000 {
			state, err := s.keepImage(&agentv1.Request{IsletManifest: raw, IsletSignature: signature, IsletDiskPath: path})
			if err != nil {
				return err.Error()
			}
			if state.Finished {
				return state.Error
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("the image was never kept")
		return ""
	}

	// Refused before it is published, and nothing left.
	bad, badPath, badPrint := diskOf(t, "bad", "", true)
	if e := keep(bad, nil, badPath); e != isletimages.ErrInspection.Error() || isletimages.Has(private, badPrint) {
		t.Fatalf("a disk with an external file kept: %q", e)
	}
	if left, _ := os.ReadDir(private); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
	good, goodPath, goodPrint := diskOf(t, "good", "", false)
	if e := keep(good, nil, goodPath); e != "" || !isletimages.Has(private, goodPrint) {
		t.Fatalf("a sound disk: %q", e)
	}
	// Once each, then never again.
	asked = nil
	if e := keep(good, nil, goodPath); e != "" || len(asked) != 0 {
		t.Fatalf("inspected again: %q, %v", e, asked)
	}

	// A layer over a parent already here that was never inspected, as a
	// resumed export left it: the parent is, and refuses both.
	putRealImage(t, private, bad, badPath, badPrint)
	layer, layerPath, layerPrint := diskOf(t, "layer", badPrint, false)
	if e := keep(layer, nil, layerPath); e != isletimages.ErrInspection.Error() || isletimages.Has(private, layerPrint) {
		t.Fatalf("a layer over a parent refused: %q", e)
	}
	if e := keep(bad, nil, badPath); e != isletimages.ErrInspection.Error() {
		t.Fatalf("an image already here answered without its inspection: %q", e)
	}
	// Nor does a new islet stand on it, here or over a signed layer.
	signature := isletfile.Sign(layer, key)
	putRealImage(t, private, layer, layerPath, layerPrint)
	if err := os.WriteFile(filepath.Join(private, layerPrint, "manifest.sig"), signature, 0444); err != nil {
		t.Fatal(err)
	}
	for _, print := range []string{badPrint, layerPrint} {
		if err := s.inspectImage(t.Context(), "p1", private, print); !errors.Is(err, isletimages.ErrInspection) {
			t.Fatalf("an islet on %s: %v", print, err)
		}
	}

	// Signed by a publisher trusted, an image keeps its way; no longer
	// trusted, it is inspected as any other.
	asked = nil
	signed, signedPath, signedPrint := diskOf(t, "signed", goodPrint, false)
	if e := keep(signed, isletfile.Sign(signed, key), signedPath); e != "" || len(asked) != 0 {
		t.Fatalf("a signed image: %q, %v", e, asked)
	}
	keys = nil
	for range 2 {
		if err := s.inspectImage(t.Context(), "p1", private, signedPrint); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{filepath.Join(private, signedPrint, "reference.qcow2")}; !slices.Equal(asked, want) {
		t.Fatalf("inspected %v, want %v", asked, want)
	}
	// A service that does not answer refuses, and marks nothing.
	alone, alonePath, alonePrint := diskOf(t, "alone", signedPrint, false)
	putRealImage(t, private, alone, alonePath, alonePrint)
	s.callVault = func(context.Context, *vaultv1.Request) (*vaultv1.Response, error) {
		return nil, errors.New("no service")
	}
	for range 2 {
		if err := s.inspectImage(t.Context(), "p1", private, alonePrint); !errors.Is(err, isletimages.ErrUninspected) {
			t.Fatalf("without the service: %v", err)
		}
	}
}

// putRealImage places the image as root left it before any inspection.
func putRealImage(t *testing.T, dir string, raw []byte, path, print string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, print)
	if err := os.MkdirAll(target, 0755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"reference.qcow2": b, "manifest.json": raw} {
		if err := os.WriteFile(filepath.Join(target, name), data, 0444); err != nil {
			t.Fatal(err)
		}
	}
}

// The request names the very file held, and what its manifest says of it.
func TestImageInspectionRequest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reference.qcow2")
	if err := os.WriteFile(path, nil, 0444); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var m isletfile.Manifest
	if err := json.Unmarshal([]byte(`{"disk":{"capacity":7,"sha256":"`+strings.Repeat("a", 64)+`"},"from":{"sha256":"`+strings.Repeat("b", 64)+`"}}`), &m); err != nil {
		t.Fatal(err)
	}
	err = imageInspector("p1", func(_ context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if i := r.ImageInspection; i.Path != path || i.Inode == 0 || i.Capacity != 7 || i.Backing != isletfile.LayerParent(strings.Repeat("b", 64)) {
			t.Errorf("asked %v", i)
		}
		return imagesAccepted(t.Context(), r)
	})(t.Context(), f, m)
	if err != nil {
		t.Fatal(err)
	}
}
