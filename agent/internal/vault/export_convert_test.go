package vault

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/diskimage"
)

func TestExportConversionRefusesRootAndSessionIdentity(t *testing.T) {
	v, f := newFake(t)
	w := who{uid: testUID, person: "alice"}
	v.ExportWork = filepath.Join(filepath.Dir(v.Images), "work")
	f.mounts[filepath.Join(v.ExportWork, w.person)] = true
	f.opened[exportWorkMapper(w.person)] = true
	for _, uid := range []uint32{0, w.uid} {
		v.WorkCredential = func() (*syscall.Credential, error) {
			return &syscall.Credential{Uid: uid, Gid: 987}, nil
		}
		outcome, err := v.convertExportDisk(t.Context(), w, "islet-00000001")
		if outcome != vaultv1.Outcome_OUTCOME_FAILED || err == nil ||
			err.Error() != "conversion requires a separate unprivileged account" {
			t.Fatalf("conversion admitted identity %d: %v %v", uid, outcome, err)
		}
	}
}

// An image of the person, copied in the workspace, is set over the common
// one below it, and the layers over it, whatever their headers name.
func TestExportFlattensOverCarriedImages(t *testing.T) {
	for _, name := range []string{"qemu-img", "qemu-io"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(name + " unavailable")
		}
	}
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
	images, dir := t.TempDir(), t.TempDir()
	root, own, layer := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	below := filepath.Join(images, root, "reference.qcow2")
	if err := os.Mkdir(filepath.Dir(below), 0700); err != nil {
		t.Fatal(err)
	}
	run("qemu-img", "create", "-f", "qcow2", below, "1M")
	run("qemu-io", "-f", "qcow2", "-c", "write -P 1 0 64k", below)
	parent := below
	for i, path := range []string{ExportLayerName(own), ExportLayerName(layer), ExportDiskInput} {
		path = filepath.Join(dir, path)
		run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", parent, path)
		run("qemu-io", "-f", "qcow2", "-c", fmt.Sprintf("write -P %d %dk 64k", i+2, (i+1)*64), path)
		parent = path
	}
	for _, name := range []string{ExportLayerName(own), ExportLayerName(layer), ExportDiskInput} {
		run("qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", "/nonexistent/elsewhere.qcow2", filepath.Join(dir, name))
	}
	job := ExportJob{Image: own, Parents: []string{root}, Carried: 1, Capacity: 1 << 20, Layers: []string{layer}}
	if outcome, err := flattenExport(t.Context(), diskimage.Tools{}, images, dir, job); err != nil || outcome != vaultv1.Outcome_OUTCOME_DONE {
		t.Fatalf("%v %v", outcome, err)
	}
	for i := range 4 {
		run("qemu-io", "-r", "-f", "qcow2", "-c", fmt.Sprintf("read -P %d %dk 64k", i+1, i*64), filepath.Join(dir, ExportDiskOutput))
	}
}

func TestExportJobBoundsCarriedImages(t *testing.T) {
	for carried, valid := range map[int]bool{-1: false, 0: true, 1: true, 2: false} {
		raw, err := json.Marshal(ExportJob{Image: strings.Repeat("a", 64), Capacity: 1, Carried: carried})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), ExportDiskJob)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readExportJob(path); (err == nil) != valid {
			t.Errorf("%d carried: %v", carried, err)
		}
	}
}
