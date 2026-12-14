package personaldir

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// A sealed file reads back as written; changed, older, or of another person
// or name, it is refused; removed, it is not there.
func TestSeal(t *testing.T) {
	root := t.TempDir()
	s, err := OpenSealer(filepath.Join(root, "seal.key"), filepath.Join(root, "seals.json"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := Open(t.TempDir(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	f := s.Seal(d, "p1")
	if err := f.Write("policy.json", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	old, _ := d.Read("policy.json", 1024)
	if err := f.Write("policy.json", []byte("v2")); err != nil {
		t.Fatal(err)
	}
	if b, err := f.Read("policy.json", 64); err != nil || string(b) != "v2" {
		t.Fatalf("read %q, %v", b, err)
	}
	// The older version put back by the person.
	if err := d.Write("policy.json", old); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Read("policy.json", 64); !errors.Is(err, ErrSealBroken) {
		t.Fatalf("older accepted: %v", err)
	}
	// Changed by the person.
	if err := f.Write("policy.json", []byte("v3")); err != nil {
		t.Fatal(err)
	}
	b, _ := d.Read("policy.json", 1024)
	b[len(b)-1] = 'X'
	d.Write("policy.json", b)
	if _, err := f.Read("policy.json", 64); !errors.Is(err, ErrSealBroken) {
		t.Fatalf("changed accepted: %v", err)
	}
	// Moved to another name, or to another person.
	if err := f.Write("holders.json", []byte("x")); err != nil {
		t.Fatal(err)
	}
	h, _ := d.Read("holders.json", 1024)
	d.Write("lends.json", h)
	if _, err := f.Read("lends.json", 64); !errors.Is(err, ErrSealBroken) {
		t.Fatal("another name accepted")
	}
	if _, err := s.Seal(d, "p2").Read("holders.json", 64); !errors.Is(err, ErrSealBroken) {
		t.Fatal("another person accepted")
	}
	// Written by hand, unsealed.
	d.Write("plain.json", []byte("{}"))
	if _, err := f.Read("plain.json", 64); !errors.Is(err, ErrSealBroken) {
		t.Fatal("unsealed accepted")
	}
	// Removed: not there.
	os.Remove(filepath.Join(d.f.Name()))
	if _, err := f.Read("missing.json", 64); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	// The key and the revisions kept: after a restart, the same.
	again, err := OpenSealer(filepath.Join(root, "seal.key"), filepath.Join(root, "seals.json"))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := again.Seal(d, "p1").Read("holders.json", 64); err != nil || string(b) != "x" {
		t.Fatalf("after a restart: %q, %v", b, err)
	}
	if info, _ := os.Stat(filepath.Join(root, "seal.key")); info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", info.Mode().Perm())
	}
}
