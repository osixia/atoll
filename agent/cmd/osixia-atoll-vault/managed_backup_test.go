package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/osixia/atoll/agent/internal/isletimages"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/backups"
	"github.com/osixia/atoll/contracts/isletfile"
)

func TestManagedBackupUsesTheIsletAccount(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an ordinary test account")
	}
	if _, err := exec.LookPath("/usr/bin/qemu-img"); err != nil {
		t.Skip("qemu-img unavailable")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.qcow2")
	cmd := exec.Command("/usr/bin/qemu-img", "create", "-q", "-f", "qcow2", disk, "1M")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("test disk: %v: %s", err, out)
	}
	req := &vaultv1.ManagedBackup{
		Action: "save", Argument: "Essai", Disk: disk, Machine: "demo",
		Uid: uint32(os.Geteuid()), Gid: uint32(os.Getegid()),
	}
	if _, err := managedBackupDo(req); err != nil {
		t.Fatal(err)
	}
	req.Action = "list"
	data, err := managedBackupDo(req)
	if err != nil {
		t.Fatal(err)
	}
	var report struct{ Points []backups.Point }
	if err := json.Unmarshal(data, &report); err != nil || len(report.Points) != 1 || report.Points[0].Name != "Essai" {
		t.Fatalf("unexpected backup report %q: %v", data, err)
	}
	req.Uid++
	if _, err := managedBackupDo(req); err == nil {
		t.Fatal("worker accepted a backup for a different account")
	}
}

// The worker runs as the islet and reads the references osixia-atoll-agent
// keeps as root: a personal frozen reference is found where it is, with the
// images under it, as long as they are of their keeper, never through a
// link.
func TestReferenceChainReadsTheKeptImages(t *testing.T) {
	dir := t.TempDir()
	common, refs := filepath.Join(dir, "images"), filepath.Join(dir, "references")
	own := filepath.Join(refs, "p1", "images")
	saved := []any{commonImages, personalReferences, referenceOwner}
	t.Cleanup(func() {
		commonImages, personalReferences, referenceOwner = saved[0].(string), saved[1].(string), saved[2].(uint32)
	})
	commonImages, personalReferences = common, refs
	put := func(root, content, from string, files map[string]string) string {
		t.Helper()
		sum := sha256.Sum256([]byte(content))
		print := hex.EncodeToString(sum[:])
		m := map[string]any{"format": isletfile.Format, "name": "Internet", "version": "1", "system": "linux", "architecture": "amd64",
			"created": "2026-11-01T10:00:00Z", "publisher": map[string]any{"id": "osixia", "islet": "internet"},
			"disk":   map[string]any{"size": len(content), "capacity": 1073741824, "sha256": print},
			"wishes": map[string]any{"memoryMiB": 1024, "cpus": 1, "screens": 1}}
		if from != "" {
			m["from"] = map[string]any{"name": "Base", "version": "1", "sha256": from, "capacity": 1073741824}
		}
		manifest, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, print), 0o755); err != nil {
			t.Fatal(err)
		}
		all := map[string]string{"reference.qcow2": content, "manifest.json": string(manifest)}
		maps.Copy(all, files)
		for name, data := range all {
			if err := os.WriteFile(filepath.Join(root, print, name), []byte(data), 0o444); err != nil {
				t.Fatal(err)
			}
		}
		return print
	}
	base := put(common, "base", "", nil)
	top := put(common, "top", base, nil)
	frozen := put(own, "frozen", top, map[string]string{isletimages.FrozenFile: `{"parent":"` + top + `","from":"","created":1}`})
	layer := func(root, print string) string { return filepath.Join(root, print, "reference.qcow2") }
	r := &vaultv1.ManagedBackup{Disk: "/run/osixia-atoll/islet-storage/p1/islet-00000001/disk.qcow2", ReferenceImage: frozen, PersonalReference: true}

	referenceOwner = uint32(os.Geteuid())
	reference, parents, err := referenceChain(r)
	if want := []string{layer(own, frozen), layer(common, top), layer(common, base)}; err != nil || reference != want[0] || !slices.Equal(parents, want) {
		t.Fatalf("chain %s %v, %v; want %v", reference, parents, err, want)
	}
	// Kept by another account than the expected keeper: not trusted.
	referenceOwner = uint32(os.Geteuid()) + 1
	if _, parents, err := referenceChain(r); err == nil {
		t.Fatalf("images of another owner accepted: %v", parents)
	}
	// Its frozen parent through a link: refused.
	referenceOwner = uint32(os.Geteuid())
	frozenFile := filepath.Join(own, frozen, isletimages.FrozenFile)
	copied := filepath.Join(dir, "frozen.json")
	if err := os.Rename(frozenFile, copied); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(copied, frozenFile); err != nil {
		t.Fatal(err)
	}
	if _, parents, err := referenceChain(r); err == nil {
		t.Fatalf("frozen image read through a link: %v", parents)
	}
}
