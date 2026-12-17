package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/portable"
)

func planJSON(t *testing.T, p restorePlan) string {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The plan names the files of one islet of the package, nothing else.
func TestParsePlanIsStrict(t *testing.T) {
	print := strings.Repeat("ab", 32)
	file := func(path string, size int64) portable.File { return portable.File{Path: path, Print: print, Size: size} }
	disk := file("islets/islet-1/disk.qcow2", 10)
	if _, err := parsePlan(planJSON(t, restorePlan{Disk: disk, Layers: []portable.File{file("islets/images/"+strings.Repeat("c", 64)+"/reference.qcow2", 10)},
		Firmware: []portable.File{file("islets/islet-1/uefi-vars.fd", 10), file("islets/islet-1/tpm/tpm2-00.permall", 10)}})); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []restorePlan{
		{Disk: file("islets/../disk.qcow2", 10)},
		{Disk: file("preferences.json", 10)},
		{Disk: disk, Layers: []portable.File{file("islets/images/x/reference.qcow2", 10)}},
		{Disk: disk, Firmware: []portable.File{file("islets/islet-2/uefi-vars.fd", 10)}},
		{Disk: disk, Firmware: []portable.File{file("islets/islet-1/islet.json", 10)}},
		{Disk: disk, Firmware: []portable.File{file("islets/islet-1/tpm/../../x", 10)}},
		{Disk: disk, Firmware: []portable.File{file("islets/islet-1/uefi-vars.fd", maxNVRAM+1)}},
		{Disk: disk, Firmware: []portable.File{file("islets/islet-1/uefi-vars.fd", 10), file("islets/islet-1/uefi-vars.fd", 10)}},
		{Disk: portable.File{Path: "islets/islet-1/disk.qcow2", Print: "x", Size: 10}},
	} {
		if _, err := parsePlan(planJSON(t, bad)); err == nil {
			t.Fatalf("plan accepted: %+v", bad)
		}
	}
	if _, err := parsePlan(`{"disk":{},"other":1}`); err == nil {
		t.Fatal("unknown field accepted")
	}
}

// The islet takes the disk and firmware of the package only as their prints
// say: rebuilt over its own reference, layers folded in; a file changed after
// the import leaves its former disk.
func TestRestoreIsletFromPackage(t *testing.T) {
	qemuImg, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Skip("qemu-img unavailable")
	}
	qemuIO, err := exec.LookPath("qemu-io")
	if err != nil {
		t.Skip("qemu-io unavailable")
	}
	ctx := context.Background()
	dir := t.TempDir()
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
	}
	base := filepath.Join(dir, "base.qcow2")
	layer := filepath.Join(dir, "layer.qcow2")
	source := filepath.Join(dir, "source.qcow2")
	run(qemuImg, "create", "-q", "-f", "qcow2", base, "16M")
	run(qemuImg, "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, layer)
	run(qemuIO, "-f", "qcow2", "-c", "write -P 0x63 1M 64K", layer)
	run(qemuImg, "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", layer, source)
	run(qemuIO, "-f", "qcow2", "-c", "write -P 0xa5 2M 64K", source)
	run(qemuImg, "snapshot", "-c", "old", source)

	space := filepath.Join(dir, "space")
	content := filepath.Join(space, portable.PackageName, "content")
	var plan restorePlan
	add := func(path string, data []byte, extents []portable.Range) portable.File {
		t.Helper()
		target := filepath.Join(content, path)
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			t.Fatal(err)
		}
		f := portable.File{Path: path, Size: int64(len(data)), Sparse: extents != nil, Extents: extents}
		h := sha256.New()
		if _, err := io.Copy(h, f.Reader(bytes.NewReader(data))); err != nil {
			t.Fatal(err)
		}
		f.Print = hex.EncodeToString(h.Sum(nil))
		return f
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	plan.Layers = []portable.File{add("islets/images/"+strings.Repeat("d", 64)+"/reference.qcow2", read(layer), nil)}
	plan.Disk = add("islets/islet-9/disk.qcow2", read(source), nil)
	// Boot variables kept sparse: only their allocated bytes travel.
	nvram := make([]byte, 8192)
	copy(nvram[4096:], "variables")
	plan.Firmware = []portable.File{
		add("islets/islet-9/uefi-vars.fd", nvram, []portable.Range{{Offset: 4096, Length: 9}}),
		add("islets/islet-9/tpm/tpm2-00.permall", []byte("guest TPM"), nil),
	}
	plan, err = parsePlan(planJSON(t, plan))
	if err != nil {
		t.Fatal(err)
	}
	// The export's own files are gone: nothing follows them.
	for _, f := range []string{layer, source} {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	restore := func(name string) (*vaultv1.ManagedBackup, error) {
		t.Helper()
		islet := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Join(islet, "tpm"), 0o700); err != nil {
			t.Fatal(err)
		}
		r := &vaultv1.ManagedBackup{Disk: filepath.Join(islet, "disk.qcow2"), Nvram: filepath.Join(islet, nvramFile), Tpm: filepath.Join(islet, "tpm"), Capacity: 16 << 20}
		if err := os.WriteFile(r.Disk, []byte("former"), 0o600); err != nil {
			t.Fatal(err)
		}
		files, err := openPackageFiles(space, uint32(os.Getuid()), plan.files())
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			for _, f := range files {
				f.Close()
			}
		}()
		readers := make([]io.Reader, len(files))
		for i, f := range plan.files() {
			readers[i] = f.Reader(files[i])
		}
		return r, restoreIslet(ctx, r, plan, io.MultiReader(readers...), base, []string{base})
	}
	r, err := restore("islet-a")
	if err != nil {
		t.Fatal(err)
	}
	run(qemuIO, "-r", "-f", "qcow2", "-c", "read -P 0x63 1M 64K", r.Disk)
	run(qemuIO, "-r", "-f", "qcow2", "-c", "read -P 0xa5 2M 64K", r.Disk)
	out, err := exec.Command(qemuImg, "info", "--output=json", "-U", r.Disk).Output()
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		Backing   string `json:"backing-filename"`
		Snapshots []any  `json:"snapshots"`
	}
	if err := json.Unmarshal(out, &info); err != nil || info.Backing != base || len(info.Snapshots) != 0 {
		t.Fatalf("restored disk: %s", out)
	}
	if got := read(r.Nvram); !bytes.Equal(got, nvram) {
		t.Fatal("boot variables changed")
	}
	if got := read(filepath.Join(r.Tpm, "tpm2-00.permall")); string(got) != "guest TPM" {
		t.Fatal("TPM state lost")
	}
	if _, err := os.Stat(filepath.Join(dir, "islet-a", ".restore")); !os.IsNotExist(err) {
		t.Fatal("staging left behind")
	}

	// The session changes the disk of the package after the import.
	disk := filepath.Join(content, plan.Disk.Path)
	changed := read(disk)
	changed[len(changed)-1] ^= 1
	if err := os.WriteFile(disk, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err = restore("islet-b")
	if err == nil || !strings.Contains(err.Error(), "print") {
		t.Fatalf("changed disk accepted: %v", err)
	}
	if got := read(r.Disk); string(got) != "former" {
		t.Fatal("a refused restore changed the disk")
	}
	if _, err := os.Stat(filepath.Join(dir, "islet-b", ".restore")); !os.IsNotExist(err) {
		t.Fatal("staging left behind")
	}
}

// The files of the package are those of the session account: regular, a
// single link, no symbolic link, of the size sealed.
func TestOpenPackageFilesRefusesLinks(t *testing.T) {
	space := t.TempDir()
	content := filepath.Join(space, portable.PackageName, "content", "islets", "islet-1")
	if err := os.MkdirAll(content, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(content, "disk.qcow2")
	want := []portable.File{{Path: "islets/islet-1/disk.qcow2", Print: strings.Repeat("ab", 32), Size: 4}}
	uid := uint32(os.Getuid())
	if err := os.Symlink(outside, disk); err != nil {
		t.Fatal(err)
	}
	if _, err := openPackageFiles(space, uid, want); err == nil {
		t.Fatal("symbolic link followed")
	}
	os.Remove(disk)
	if err := os.Link(outside, disk); err != nil {
		t.Fatal(err)
	}
	if _, err := openPackageFiles(space, uid, want); err == nil {
		t.Fatal("hard link accepted")
	}
	os.Remove(disk)
	if err := os.WriteFile(disk, []byte("longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openPackageFiles(space, uid, want); err == nil {
		t.Fatal("size other than sealed accepted")
	}
	if _, err := openPackageFiles(space, uid+1, want); err == nil {
		t.Fatal("file of another account accepted")
	}
	if err := os.WriteFile(disk, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := openPackageFiles(space, uid, want)
	if err != nil {
		t.Fatal(err)
	}
	files[0].Close()
}
