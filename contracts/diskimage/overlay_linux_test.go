package diskimage

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCreateOverlayNeverReplacesAnExistingDisk(t *testing.T) {
	if _, err := exec.LookPath(qemuImg); err != nil {
		t.Skip("qemu-img unavailable")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.qcow2")
	parent := filepath.Join(dir, "not-yet-published.qcow2")
	if err := CreateOverlay(context.Background(), parent, disk, 1<<20); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(disk)
	if err != nil || before.Mode().Perm() != 0600 {
		t.Fatalf("private disk: %v, %v", before, err)
	}
	if err := CreateOverlay(context.Background(), parent, disk, 2<<20); !errors.Is(err, os.ErrExist) {
		t.Fatalf("an existing disk should be kept: %v", err)
	}
	after, err := os.Stat(disk)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("existing disk was replaced: %v", err)
	}
}
