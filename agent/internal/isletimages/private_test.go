package isletimages

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"crypto/sha256"
	"encoding/hex"
	"github.com/osixia/atoll/contracts/isletfile"
)

func TestPrivateStoresAreIndependentAndPinned(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	a, err := OpenPrivate(first, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := OpenPrivate(second, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	content := []byte("private image")
	sum := sha256.Sum256(content)
	print := hex.EncodeToString(sum[:])
	src := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(src, content, 0600); err != nil {
		t.Fatal(err)
	}
	m := isletfile.Manifest{Disk: isletfile.Disk{SHA256: print, Size: int64(len(content))}}
	if err := KeepContext(context.Background(), a.Images(), m, []byte("manifest"), nil, src, os.Getuid(), nil); err != nil {
		t.Fatal(err)
	}
	if !Has(a.Images(), print) || Has(b.Images(), print) {
		t.Fatal("private image shared with another space")
	}
	// Rename the visible parent. Our descriptor still names the original store.
	original := filepath.Join(first, "islets", "references")
	moved := original + "-moved"
	if err := os.Rename(original, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(second, original); err != nil {
		t.Fatal(err)
	}
	if !Has(a.Images(), print) || Has(b.Images(), print) {
		t.Fatal("descriptor redirected through a link")
	}
	if _, err := OpenPrivate(first, os.Getuid()); err == nil {
		t.Fatal("followed replacement link")
	}
}

func TestPrivateStoreRefusesLinks(t *testing.T) {
	space := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(space, "islets")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPrivate(space, os.Getuid()); err == nil {
		t.Fatal("followed session link")
	}
	entries, err := os.ReadDir(outside)
	if err != nil || len(entries) != 0 {
		t.Fatal("wrote outside personal space")
	}
}

func TestCarryPreservesPrivateReferences(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	roots, err := OpenPrivate(from, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("reference to carry")
	sum := sha256.Sum256(body)
	print := hex.EncodeToString(sum[:])
	m := isletfile.Manifest{Format: isletfile.Format, Name: "Internet", Version: "1", System: "linux", Architecture: "amd64", Created: time.Now().UTC(), Disk: isletfile.Disk{SHA256: print, Size: int64(len(body)), Capacity: 1 << 30}, Wishes: isletfile.Wishes{MemoryMiB: 1024, CPUs: 1, Screens: 1}}
	raw, _ := json.Marshal(m)
	if err := KeepStreamContext(context.Background(), roots.Images(), m, raw, nil, bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	if err := RegistryProof(roots.Images(), print, []byte("index"), []byte("signature")); err != nil {
		t.Fatal(err)
	}
	roots.Close()
	if err := Carry(context.Background(), from, to, os.Getuid(), filepath.Join(t.TempDir(), "bases")); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(from, "islets", "references", "images")
	destination := filepath.Join(to, "islets", "references", "images")
	for _, name := range []string{"catalog.json", "catalog.sig"} {
		info, err := os.Stat(filepath.Join(destination, print, name))
		if err != nil || info.Mode().Perm() != 0400 {
			t.Fatalf("carry exposed catalog proof: %v, %v", info, err)
		}
	}
	if !Has(source, print) || !Has(destination, print) {
		t.Fatal("carry lost an immutable reference")
	}
}
