package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/diskimage"
)

func TestInspectImageOnlyTheFileHeld(t *testing.T) {
	if _, err := os.Stat("/usr/bin/qemu-img"); err != nil {
		t.Skip("qemu-img unavailable")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "reference.qcow2")
	if out, err := exec.Command("/usr/bin/qemu-img", "create", "-q", "-f", "qcow2", path, "1M").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := os.Chmod(path, 0444); err != nil {
		t.Fatal(err)
	}
	request := func(change func(*vaultv1.ImageInspection)) *vaultv1.ImageInspection {
		var st syscall.Stat_t
		if err := syscall.Stat(path, &st); err != nil {
			t.Fatal(err)
		}
		r := &vaultv1.ImageInspection{Path: path, Device: uint64(st.Dev), Inode: st.Ino, Capacity: 1 << 20}
		if change != nil {
			change(r)
		}
		return r
	}
	if err := inspectImage(t.Context(), request(nil), diskimage.Tools{}); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*vaultv1.ImageInspection){
		"another file":  func(r *vaultv1.ImageInspection) { r.Inode++ },
		"a link":        func(r *vaultv1.ImageInspection) { r.Path = link },
		"a relative":    func(r *vaultv1.ImageInspection) { r.Path = "reference.qcow2" },
		"no capacity":   func(r *vaultv1.ImageInspection) { r.Capacity = 0 },
		"other backing": func(r *vaultv1.ImageInspection) { r.Backing = "../../images/x/reference.qcow2" },
	} {
		if err := inspectImage(t.Context(), request(change), diskimage.Tools{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := inspectImage(t.Context(), nil, diskimage.Tools{}); err == nil {
		t.Error("an empty request accepted")
	}
	// Writable, its content could change after the inspection.
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := inspectImage(t.Context(), request(nil), diskimage.Tools{}); err == nil {
		t.Error("a writable file accepted")
	}
}
