package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A bridge can report removable=0 for a USB disk. The installer must
// recheck the bus even when the kernel reuses the chosen disk's name.
func TestFixedUSBDiskReplacesTarget(t *testing.T) {
	sys := t.TempDir()
	block := filepath.Join(sys, "block")
	fakeDisk(t, block, "sda", 64<<30, 0) // installation medium
	attach := func(bus, name string) {
		t.Helper()
		dir := filepath.Join("devices", "pci0000:00", bus, "host2", "target2:0:0", "2:0:0:0", "block")
		fakeDisk(t, filepath.Join(sys, dir), name, 64<<30, 0)
		if err := os.Symlink(filepath.Join("..", dir, name), filepath.Join(block, name)); err != nil {
			t.Fatal(err)
		}
	}
	attach("0000:00:02.0/ata1", "sdb")
	attach("0000:00:03.0/usb2/2-1/2-1:1.0", "sdc")
	if got, _, err := candidates(block, "sda"); err != nil || !slices.Equal(got, []string{"sdb"}) {
		t.Fatalf("with internal disk: %v, %v", got, err)
	}

	if err := os.Remove(filepath.Join(block, "sdb")); err != nil {
		t.Fatal(err)
	}
	attach("0000:00:03.0/usb2/2-2/2-2:1.0", "sdb")
	if got, _, err := candidates(block, "sda"); !errors.Is(err, errNoDisk) || len(got) != 0 {
		t.Fatalf("after replacement: %v, %v", got, err)
	}
}

func TestTargetMustStillBeTheSameDisk(t *testing.T) {
	sys := t.TempDir()
	fakeDisk(t, sys, "vda", 64<<30, 0)
	_, sequences, err := candidates(sys, "sda")
	if err != nil || !sameTarget(sys, "sda", "vda", sequences["vda"], false) {
		t.Fatal("original disk unavailable", err)
	}
	for _, attr := range []string{"removable", "ro", "diskseq"} {
		path := filepath.Join(sys, "vda", attr)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if sameTarget(sys, "sda", "vda", sequences["vda"], false) {
			t.Fatalf("accepted missing %s", attr)
		}
		fakeDisk(t, sys, "vda", 64<<30, 0)
	}
	if err := os.WriteFile(filepath.Join(sys, "vda", "diskseq"), []byte("2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if sameTarget(sys, "sda", "vda", sequences["vda"], false) {
		t.Fatal("accepted a replacement under the original name")
	}
}
