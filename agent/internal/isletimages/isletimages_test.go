package isletimages

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
)

func manifestOf(disk []byte) isletfile.Manifest {
	sum := sha256.Sum256(disk)
	return isletfile.Manifest{Disk: isletfile.Disk{Size: int64(len(disk)), SHA256: hex.EncodeToString(sum[:])}}
}

func TestKeep(t *testing.T) {
	disk := []byte("the disk of an islet")
	m := manifestOf(disk)
	from := filepath.Join(t.TempDir(), "disk.qcow2")
	if err := os.WriteFile(from, disk, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "images")
	var copied int64
	if err := Keep(dir, m, []byte("{}"), []byte("sig"), from, os.Getuid(), func(done int64) { copied = done }); err != nil {
		t.Fatal(err)
	}
	if !Has(dir, m.Disk.SHA256) || copied != m.Disk.Size {
		t.Fatalf("image not kept, %d copied", copied)
	}
	kept := filepath.Join(dir, m.Disk.SHA256)
	for path, mode := range map[string]os.FileMode{kept: 0o755, filepath.Join(kept, diskFile): 0o444, filepath.Join(kept, manifestFile): 0o444, filepath.Join(kept, signatureFile): 0o444} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("%s: %v %v", path, info, err)
		}
	}
	// A copy: changing the file given changes nothing kept.
	if err := os.WriteFile(from, []byte("changed after"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(kept, diskFile)); string(b) != string(disk) {
		t.Fatal("kept disk follows the file given")
	}
	// Kept already: nothing read again.
	if err := Keep(dir, m, nil, nil, "/nonexistent", os.Getuid(), nil); err != nil {
		t.Fatal(err)
	}
	if got := List(dir); len(got) != 1 || got[0] != m.Disk.SHA256 {
		t.Fatalf("list %v", got)
	}
	if err := Remove(dir, m.Disk.SHA256); err != nil || Has(dir, m.Disk.SHA256) {
		t.Fatalf("remove: %v", err)
	}
}

func TestKeepRefuses(t *testing.T) {
	disk := []byte("the disk of an islet")
	m := manifestOf(disk)
	base := t.TempDir()
	from := filepath.Join(base, "disk.qcow2")
	if err := os.WriteFile(from, disk, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link.qcow2")
	if err := os.Symlink(from, link); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(base, "other.qcow2")
	if err := os.WriteFile(other, []byte("another disk, same size"[:len(disk)]), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "images")
	for name, c := range map[string]struct {
		path  string
		owner int
		m     isletfile.Manifest
	}{
		"link":         {link, os.Getuid(), m},
		"other owner":  {from, os.Getuid() + 1, m},
		"other disk":   {other, os.Getuid(), m},
		"other size":   {from, os.Getuid(), isletfile.Manifest{Disk: isletfile.Disk{Size: m.Disk.Size + 1, SHA256: m.Disk.SHA256}}},
		"bad print":    {from, os.Getuid(), isletfile.Manifest{Disk: isletfile.Disk{Size: m.Disk.Size, SHA256: "../x"}}},
		"a directory":  {base, os.Getuid(), m},
		"missing file": {filepath.Join(base, "missing"), os.Getuid(), m},
	} {
		if err := Keep(dir, c.m, nil, nil, c.path, c.owner, nil); !errors.Is(err, ErrDisk) {
			t.Fatalf("%s: expected disk error, got %v", name, err)
		}
	}
	if len(List(dir)) != 0 {
		t.Fatal("something kept")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("copies left: %v", entries)
	}
}

func TestClean(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, incoming+"123"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, TransferPrefix+"123"), []byte("interrupted import"), 0600); err != nil {
		t.Fatal(err)
	}
	Clean(dir)
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("left %v", entries)
	}
	Clean(filepath.Join(dir, "missing"))
}

// A trust withdrawn during the copy leaves nothing published; an image kept
// before is refused, never removed.
func TestKeepCheckedRefusesBeforePublishing(t *testing.T) {
	disk := []byte("the disk of an islet")
	m := manifestOf(disk)
	from := filepath.Join(t.TempDir(), "disk.qcow2")
	if err := os.WriteFile(from, disk, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "images")
	revoked := func() error { return isletfile.ErrRevoked }
	if err := KeepChecked(t.Context(), dir, m, []byte("{}"), []byte("sig"), from, os.Getuid(), nil, revoked, nil); !errors.Is(err, isletfile.ErrRevoked) {
		t.Fatalf("expected revoked, got %v", err)
	}
	if Has(dir, m.Disk.SHA256) || len(List(dir)) != 0 {
		t.Fatal("image published despite its revocation")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("copy left behind: %v", entries)
	}
	if err := Keep(dir, m, []byte("{}"), []byte("sig"), from, os.Getuid(), nil); err != nil {
		t.Fatal(err)
	}
	if err := KeepChecked(t.Context(), dir, m, nil, nil, from, os.Getuid(), nil, revoked, nil); !errors.Is(err, isletfile.ErrRevoked) {
		t.Fatalf("expected revoked, got %v", err)
	}
	if !Has(dir, m.Disk.SHA256) {
		t.Fatal("an image kept before the call was removed")
	}
}
