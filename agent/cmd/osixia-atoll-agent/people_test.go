package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestPreparePerson(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	people := filepath.Join(t.TempDir(), "people")
	if err := preparePerson(people, uid, uid, gid, "p1", false); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(people, strconv.Itoa(uid))
	for path, mode := range map[string]os.FileMode{people: 0o755, dir: 0o700, filepath.Join(dir, "p1"): 0o700} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm() != mode {
			t.Fatalf("%s: %v %v", path, info, err)
		}
	}
	// Again, with what the person left in their space.
	if err := os.WriteFile(filepath.Join(dir, "p1", "kept"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := preparePerson(people, uid, uid, gid, "p1", false); err != nil {
		t.Fatal(err)
	}
	// Theirs, its rights are the person's.
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o755 {
		t.Fatalf("rights of the person changed: %v", info.Mode())
	}
	if _, err := os.Stat(filepath.Join(dir, "p1", "kept")); err != nil {
		t.Fatal(err)
	}
}

func TestPreparePersonRefusesLinks(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	base := t.TempDir()
	elsewhere := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	// A link in place of the directory of the person.
	people := filepath.Join(base, "people")
	if err := os.Mkdir(people, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(people, strconv.Itoa(uid))); err != nil {
		t.Fatal(err)
	}
	if err := preparePerson(people, uid, uid, gid, "p1", false); err == nil {
		t.Fatal("link to the directory of the person followed")
	}
	// A link in place of people.
	linked := filepath.Join(base, "linked")
	if err := os.Symlink(elsewhere, linked); err != nil {
		t.Fatal(err)
	}
	if err := preparePerson(linked, uid, uid, gid, "p1", false); err == nil {
		t.Fatal("link to people followed")
	}
	if _, err := os.Lstat(filepath.Join(elsewhere, strconv.Itoa(uid))); err == nil {
		t.Fatal("directory made through a link")
	}
}

// The vault required, no space in clear is made; one there stays.
func TestPreparePersonVaultOnly(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	people := filepath.Join(t.TempDir(), "people")
	if err := preparePerson(people, uid, uid, gid, "p1", true); err != nil {
		t.Fatal(err)
	}
	space := filepath.Join(people, strconv.Itoa(uid), "p1")
	if _, err := os.Lstat(space); !os.IsNotExist(err) {
		t.Fatalf("space in clear made: %v", err)
	}
	if err := os.Mkdir(space, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := preparePerson(people, uid, uid, gid, "p1", true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(space); err != nil {
		t.Fatalf("space left from before removed: %v", err)
	}
}
