package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// writeAtomic keeps the name of the file too, and the directories it made,
// and its failure to is an error.
func TestWriteAtomicSyncsDirectories(t *testing.T) {
	former := syncDirectory
	t.Cleanup(func() { syncDirectory = former })
	root := t.TempDir()
	path := filepath.Join(root, "a", "b", "state.json")
	var synced []string
	written := false
	syncDirectory = func(dir string) error {
		synced = append(synced, dir)
		if dir == filepath.Dir(path) {
			_, err := os.Stat(path)
			written = err == nil
		}
		return former(dir)
	}
	if err := writeAtomic(path, []byte("1")); err != nil {
		t.Fatal(err)
	}
	if want := []string{filepath.Join(root, "a"), root, filepath.Dir(path)}; !slices.Equal(synced, want) || !written {
		t.Fatalf("synchronised %v, want %v; file there first: %v", synced, want, written)
	}
	synced = nil
	if err := writeAtomic(path, []byte("2")); err != nil || len(synced) != 1 {
		t.Fatalf("%v, synchronised %v", err, synced)
	}
	failure := errors.New("disk failed")
	syncDirectory = func(string) error { return failure }
	if err := writeAtomic(path, []byte("3")); !errors.Is(err, failure) {
		t.Fatalf("directory not synchronised: %v", err)
	}
}
