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
	"regexp"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/isletimages"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/diskimage"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/portable"
)

// The same images kept for everyone and for the person, whichever came
// first: an islet over one or the other freezes, exports, restores and
// resets, with the real worker (ARCHITECTURE.md 12.9, 12.11).
func TestImageKeptTwice(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an ordinary test account")
	}
	for _, tool := range []string{"qemu-img", "qemu-io"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " unavailable")
		}
	}
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
	}
	dir := t.TempDir()
	saved := []any{commonImages, personalReferences, referenceOwner, managedDiskPath}
	t.Cleanup(func() {
		commonImages, personalReferences = saved[0].(string), saved[1].(string)
		referenceOwner, managedDiskPath = saved[2].(uint32), saved[3].(*regexp.Regexp)
	})
	commonImages, personalReferences = filepath.Join(dir, "images"), filepath.Join(dir, "references")
	referenceOwner = uint32(os.Geteuid())
	managedDiskPath = regexp.MustCompile(`^` + regexp.QuoteMeta(dir) + `/storage/p1/islet-0000000[a-z0-9]/disk\.qcow2$`)
	own := filepath.Join(personalReferences, "p1", "images")

	// keep puts the disk at path in root, under its print.
	keep := func(root, path, from string, more map[string]string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		print := hex.EncodeToString(sum[:])
		m := map[string]any{"format": isletfile.Format, "name": "Debian", "version": print[:12], "system": "linux", "architecture": "amd64",
			"created": "2026-11-01T10:00:00Z", "publisher": map[string]any{"id": "osixia", "islet": "debian"},
			"disk":   map[string]any{"size": len(data), "capacity": 16 << 20, "sha256": print},
			"wishes": map[string]any{"memoryMiB": 1024, "cpus": 1, "screens": 1}}
		if from != "" {
			m["from"] = map[string]any{"name": "Base", "version": "1", "sha256": from, "capacity": 16 << 20}
		}
		manifest, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, print), 0o755); err != nil {
			t.Fatal(err)
		}
		files := map[string]string{"reference.qcow2": string(data), "manifest.json": string(manifest)}
		for name, content := range more {
			files[name] = content
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(root, print, name), []byte(content), 0o444); err != nil {
				t.Fatal(err)
			}
		}
		return print
	}
	base := filepath.Join(dir, "base.qcow2")
	run("qemu-img", "create", "-q", "-f", "qcow2", base, "16M")
	run("qemu-io", "-f", "qcow2", "-c", "write -P 0x11 0 64K", base)
	root := keep(commonImages, base, "", nil)
	keep(own, base, "", nil)
	// A published layer names its parent by a path relative to itself.
	top := filepath.Join(dir, "top.qcow2")
	run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, top)
	run("qemu-io", "-f", "qcow2", "-c", "write -P 0x22 1M 64K", top)
	run("qemu-img", "rebase", "-u", "-q", "-f", "qcow2", "-F", "qcow2", "-b", "../../images/"+root+"/reference.qcow2", top)
	image := keep(commonImages, top, root, nil)
	keep(own, top, root, nil)

	for i, personal := range []bool{false, true} {
		t.Run(map[bool]string{false: "over the common one", true: "over the personal one"}[personal], func(t *testing.T) {
			ctx := context.Background()
			islet := filepath.Join(dir, "storage", "p1", "islet-0000000"+string(rune('1'+i)))
			if err := os.MkdirAll(islet, 0o700); err != nil {
				t.Fatal(err)
			}
			r := func(action, argument string) *vaultv1.ManagedBackup {
				return &vaultv1.ManagedBackup{Action: action, Argument: argument, Disk: filepath.Join(islet, "disk.qcow2"), Machine: "demo",
					Uid: uint32(os.Geteuid()), Gid: uint32(os.Getegid()), ReferenceImage: image, PersonalReference: personal, Capacity: 16 << 20}
			}
			do := func(action, argument string) []byte {
				t.Helper()
				report, err := managedBackupDo(r(action, argument))
				if err != nil {
					t.Fatalf("%s: %v", action, err)
				}
				return report
			}
			reference := filepath.Join(referenceImages(r("", "")), image, "reference.qcow2")
			parent := func() string {
				t.Helper()
				parent, err := diskimage.Tools{}.InspectBacking(ctx, r("", "").Disk)
				if err != nil {
					t.Fatal(err)
				}
				return parent
			}
			reads := func(pattern, where string) {
				t.Helper()
				run("qemu-io", "-r", "-f", "qcow2", "-c", "read -P "+pattern+" "+where+" 64K", r("", "").Disk)
			}
			do("prepare", "")
			if got := parent(); got != reference {
				t.Fatalf("made over %s, want %s", got, reference)
			}
			run("qemu-io", "-f", "qcow2", "-c", "write -P 0x33 2M 64K", r("", "").Disk)

			do("freeze", "")
			staged := filepath.Join(islet, frozenStaging)
			// Kept, then under another islet: its parent is the image, in
			// the place the disk named.
			frozen := keep(own, staged, root, map[string]string{isletimages.FrozenFile: `{"parent":"` + image + `","from":"","created":1}`})
			do("discard-frozen", "")
			copied := r("prepare", "")
			copied.Disk = filepath.Join(filepath.Dir(islet), "islet-0000000"+string(rune('a'+i)), "disk.qcow2")
			copied.ReferenceImage, copied.PersonalReference = frozen, true
			if err := os.MkdirAll(filepath.Dir(copied.Disk), 0o700); err != nil {
				t.Fatal(err)
			}
			for _, action := range []string{"prepare", "freeze"} {
				copied.Action = action
				if _, err := managedBackupDo(copied); err != nil {
					t.Fatalf("copy: %s: %v", action, err)
				}
			}

			transfer := strings.Repeat("A", 26)
			do("export-stage", transfer)
			exported, err := os.ReadFile(filepath.Join(islet, portable.ExportStage(transfer), "disk.qcow2"))
			if err != nil {
				t.Fatal(err)
			}
			do("discard-stage", transfer)

			do("reset", "")
			if got := parent(); got != reference {
				t.Fatalf("reset over %s, want %s", got, reference)
			}
			reads("0x11", "0")
			reads("0x22", "1M")
			reads("0", "2M")

			// Its export restored in its new disk, over the same image.
			f := portable.File{Path: "islets/islet-9/disk.qcow2", Size: int64(len(exported))}
			h := sha256.Sum256(exported)
			f.Print = hex.EncodeToString(h[:])
			from, parents, err := referenceChain(r("", ""))
			if err != nil || from != reference {
				t.Fatalf("%s, %v; want %s", from, err, reference)
			}
			if err := restoreIslet(ctx, r("", ""), restorePlan{Disk: f}, io.Reader(bytes.NewReader(exported)), from, parents); err != nil {
				t.Fatal(err)
			}
			if got := parent(); got != reference {
				t.Fatalf("restored over %s, want %s", got, reference)
			}
			reads("0x22", "1M")
			reads("0x33", "2M")
		})
	}
	// The place said not to keep it: refused, never looked for elsewhere.
	if err := os.RemoveAll(filepath.Join(own, image)); err != nil {
		t.Fatal(err)
	}
	if reference, _, err := referenceChain(&vaultv1.ManagedBackup{Disk: filepath.Join(dir, "storage/p1/islet-00000001/disk.qcow2"), ReferenceImage: image, PersonalReference: true}); err == nil {
		t.Fatalf("another copy taken instead: %s", reference)
	}
}
