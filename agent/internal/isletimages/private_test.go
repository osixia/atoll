package isletimages

import (
	"context"
	"os"
	"path/filepath"
	"testing"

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
