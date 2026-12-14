package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTransferSpaceRespectsAvailableBlocks(t *testing.T) {
	space := unix.Statfs_t{Frsize: 4096, Bavail: 2, Bfree: 100}
	if err := checkTransferFree(space, 8192); err != nil {
		t.Fatal(err)
	}
	if err := checkTransferFree(space, 8193); !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("expected insufficient space, got %v", err)
	}
}

func TestTransferBackingRejectsLinksAndAcceptsSparseFile(t *testing.T) {
	dir := t.TempDir()
	backing := filepath.Join(dir, "vault.luks")
	f, err := os.Create(backing)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 30); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := checkTransferBackingSpace(backing, 1); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(backing, link); err != nil {
		t.Fatal(err)
	}
	if err := checkTransferBackingSpace(link, 1); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("backing link not refused: %v", err)
	}
}
