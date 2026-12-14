package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func openDir(t *testing.T, path string) int {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return fd
}

// The directory of an islet is copied whole, its holes kept and its links
// left behind, then the copy is marked; an interrupted copy starts again.
func TestCarryCopiesTheIsletDirectory(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	disk, err := os.Create(filepath.Join(src, "disk.qcow2"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := disk.WriteAt([]byte("start"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := disk.WriteAt([]byte("end"), 64<<20); err != nil {
		t.Fatal(err)
	}
	disk.Close()
	if err := os.MkdirAll(filepath.Join(src, "tpm"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "tpm", "tpm2-00.permall"), []byte("tpm"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "partial"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := carryTo(openDir(t, src), openDir(t, dst)); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(dst, "disk.qcow2"), &st); err != nil || st.Size != 64<<20+3 || st.Blocks*512 >= 32<<20 {
		t.Fatalf("disk: %v, size %d, blocks %d", err, st.Size, st.Blocks)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "tpm", "tpm2-00.permall")); err != nil || string(b) != "tpm" {
		t.Fatalf("tpm: %q %v", b, err)
	}
	for _, name := range []string{"link", "partial"} {
		if _, err := os.Lstat(filepath.Join(dst, name)); !os.IsNotExist(err) {
			t.Fatalf("%s copied or kept", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dst, carriedMark)); err != nil {
		t.Fatal("copy not marked")
	}
	if err := emptyAt(openDir(t, src), 0); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(src); len(entries) != 0 {
		t.Fatalf("not emptied: %v", entries)
	}
}
