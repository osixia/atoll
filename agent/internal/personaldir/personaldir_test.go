package personaldir

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestReadWrite(t *testing.T) {
	space := t.TempDir()
	d, err := Open(space, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Read("rules.pb", 10); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if err := d.Write("rules.pb", []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if b, err := d.Read("rules.pb", 10); err != nil || string(b) != "abc" {
		t.Fatalf("read %q, %v", b, err)
	}
	// osixia-atoll-agent's alone: the folder 0700, its files 0600, none of the
	// session (here the same user, as osixia-atoll-agent runs in the tests).
	for name, want := range map[string]os.FileMode{Name: 0o700, filepath.Join(Name, "rules.pb"): 0o600} {
		st, err := os.Stat(filepath.Join(space, name))
		if err != nil || st.Mode().Perm() != want {
			t.Fatalf("%s: %v, %v", name, st.Mode(), err)
		}
	}
	if _, err := d.Read("rules.pb", 2); err == nil {
		t.Fatal("too large read")
	}
	for _, bad := range []string{"", "..", "../x", "a/b", ".hidden"} {
		if err := d.Write(bad, nil); err == nil {
			t.Fatalf("%q written", bad)
		}
	}
	info, err := os.Stat(filepath.Join(space, Name))
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("folder: %v %v", info, err)
	}
	var closed Files = Closed{}
	if _, err := closed.Read("x", 1); !errors.Is(err, fs.ErrNotExist) || !errors.Is(closed.Write("x", nil), ErrClosed) {
		t.Fatal("closed")
	}
}

// The person may put links anywhere in their space: none is followed.
func TestNoLinkFollowed(t *testing.T) {
	space := t.TempDir()
	elsewhere := t.TempDir()
	// The folder itself a link.
	if err := os.Symlink(elsewhere, filepath.Join(space, Name)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(space, os.Getuid()); err == nil {
		t.Fatal("folder through a link")
	}
	// The space reached through a link.
	link := filepath.Join(t.TempDir(), "space")
	if err := os.Symlink(elsewhere, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link, os.Getuid()); err == nil {
		t.Fatal("space through a link")
	}
	// A file a link, or with another name.
	other := t.TempDir()
	d, err := Open(other, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	target := filepath.Join(elsewhere, "secret")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(other, Name, "rules.pb")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read("rules.pb", 10); err == nil {
		t.Fatal("file through a link")
	}
	if err := os.Link(target, filepath.Join(other, Name, "names.pb")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read("names.pb", 10); err == nil {
		t.Fatal("file with another name")
	}
	// Writing replaces the link, never writes through it.
	if err := d.Write("rules.pb", []byte("new")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "x" {
		t.Fatalf("written through the link: %q", b)
	}
}

func TestIsletStorageRefusesLinks(t *testing.T) {
	space := t.TempDir()
	d, err := Open(space, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	uid := os.Getuid() + 1
	if _, err := d.OpenIsletStorage("../islet-00000001", uid, uid); err == nil {
		t.Fatal("unsafe identifier accepted")
	}
	storage := filepath.Join(space, Name, "islets")
	if err := os.Symlink(t.TempDir(), storage); err != nil {
		t.Fatal(err)
	}
	if f, err := d.OpenIsletStorage("islet-00000001", uid, uid); err == nil {
		f.Close()
		t.Fatal("islet storage followed a symlink")
	}
	if err := os.Remove(storage); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(storage, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(storage, "islet-00000001"), 0700); err != nil {
		t.Fatal(err)
	}
	if f, err := d.OpenIsletStorage("islet-00000001", uid, uid); err == nil {
		f.Close()
		t.Fatal("an existing directory owned by another account was accepted")
	}
}

func TestReadIsletStorageMakesNothing(t *testing.T) {
	space := t.TempDir()
	made, err := Open(space, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	made.Close()
	d, err := OpenReadOnly(space, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	const id = "islet-00000001"
	refused := func(why string, uid int) {
		t.Helper()
		if f, err := d.ReadIsletStorage(id, uid, os.Getgid()); err == nil {
			f.Close()
			t.Fatal(why)
		}
	}
	refused("a missing directory accepted", os.Getuid())
	parent := filepath.Join(space, Name, "islets")
	if _, err := os.Lstat(parent); !os.IsNotExist(err) {
		t.Fatal("a directory was made")
	}
	if err := os.MkdirAll(filepath.Join(parent, id), 0700); err != nil {
		t.Fatal(err)
	}
	refused("a directory of another account accepted", os.Getuid()+1)
	f, err := d.ReadIsletStorage(id, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := os.Remove(filepath.Join(parent, id)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(parent, id)); err != nil {
		t.Fatal(err)
	}
	refused("a link followed", os.Getuid())
}
