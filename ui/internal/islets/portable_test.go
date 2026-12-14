package islets

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/portable"
	"github.com/osixia/atoll/ui/internal/portableimport"
)

func TestPortableCurrentGuestRestoresNewIdentityAndFirmware(t *testing.T) {
	t.Run("signed", func(t *testing.T) { testPortableCurrentGuest(t, true) })
	t.Run("unsigned", func(t *testing.T) { testPortableCurrentGuest(t, false) })
}

func testPortableCurrentGuest(t *testing.T, signed bool) {
	if _, err := exec.LookPath(qemuImg); err != nil {
		t.Skip("qemu-img unavailable")
	}
	qemuIO, err := exec.LookPath("qemu-io")
	if err != nil {
		t.Skip("qemu-io unavailable")
	}
	ctx := context.Background()
	space := t.TempDir()
	work := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(qemuImg, args...).CombinedOutput(); err != nil {
			t.Fatalf("qemu: %v %s", err, out)
		}
	}
	base := filepath.Join(work, "base.qcow2")
	source := filepath.Join(work, "source.qcow2")
	run("create", "-f", "qcow2", base, "1G")
	run("create", "-f", "qcow2", "-F", "qcow2", "-b", base, source)
	run("resize", "-f", "qcow2", source, "2G")
	if out, err := exec.Command(qemuIO, "-f", "qcow2", "-c", "write -P 0xa5 1536M 4k", source).CombinedOutput(); err != nil {
		t.Fatalf("write into expanded disk: %v %s", err, out)
	}
	run("snapshot", "-c", "old-backup", source)
	s, _ := newStore(t)
	s.Dir = filepath.Join(space, "islets")
	s.inspect = nil
	// osixia-atoll-agent, whose islet account takes the disk and the firmware left
	// in the work folder (ARCHITECTURE.md 11.1).
	s.Restore = func(_ context.Context, id, work string) error {
		dir := filepath.Join(s.Dir, work)
		if err := os.Rename(filepath.Join(dir, "current.qcow2"), s.Paths(id).Disk); err != nil {
			return err
		}
		return filepath.WalkDir(filepath.Join(dir, "firmware"), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(filepath.Join(dir, "firmware"), path)
			target := filepath.Join(s.Dir, id, rel)
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			return os.Rename(path, target)
		})
	}
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, _ := ed25519.GenerateKey(nil)
	s.Keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	image, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(image)
	hash := hex.EncodeToString(sum[:])
	manifest := testManifest()
	manifest.Publisher = &isletfile.Publisher{ID: "osixia", Islet: "internet"}
	manifest.Disk.Size = int64(len(image))
	manifest.Disk.SHA256 = hash
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var signature []byte
	policyImage := ""
	if signed {
		signature = isletfile.Sign(raw, private)
		policyImage = "osixia/internet"
	}
	if err := keepAsAgent(s, raw, signature, base); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(space, portable.PackageName)
	descriptor := portable.Package{Format: portable.PackageFormat, PackageID: hash, SourceIslets: map[string]string{"workspace": "islet-99"}}
	add := func(name string, data []byte) {
		t.Helper()
		sum := sha256.Sum256(data)
		descriptor.Files = append(descriptor.Files, portable.File{Path: name, Print: hex.EncodeToString(sum[:]), Size: int64(len(data))})
		target := filepath.Join(folder, "content", name)
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	disk, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	add("islets/islet-99/disk.qcow2", disk)
	add("islets/islet-99/islet.json", []byte(`{"id":"islet-99","name":"Mon bureau","memoryMiB":999999}`))
	add("islets/islet-99/uefi-vars.fd", []byte("guest firmware"))
	add("islets/islet-99/tpm/tpm2-00.permall", []byte("guest TPM"))
	metadata, _ := json.Marshal(descriptor)
	if err := os.WriteFile(filepath.Join(folder, "manifest.json"), metadata, 0600); err != nil {
		t.Fatal(err)
	}
	p, err := portableimport.Open(space)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	rules := policy.Policy{Islets: map[string]policy.Islet{"workspace": {Image: policyImage, InitialImage: hash}}}
	mapping, err := s.RestorePortable(ctx, p, rules)
	if err != nil {
		t.Fatal(err)
	}
	id := mapping["islet-99"]
	if id == "" || id == "islet-99" {
		t.Fatal("source VM identity reused")
	}
	record, ok := s.find(id)
	if !ok || record.Name != "Mon bureau" || record.MemoryMiB != manifest.Wishes.MemoryMiB {
		t.Fatal("custom name lost or source resources reused")
	}
	if record.Verified != signed || !signed && record.Publisher != "" {
		t.Fatal("publisher trust changed during restoration")
	}
	for _, name := range []string{"uefi-vars.fd", "tpm/tpm2-00.permall"} {
		expected, _ := os.ReadFile(filepath.Join(folder, "content", "islets/islet-99", name))
		actual, err := os.ReadFile(filepath.Join(s.Dir, id, name))
		if err != nil || string(actual) != string(expected) {
			t.Fatalf("firmware %s lost: %v", name, err)
		}
	}
	if err := InspectPortableLayer(ctx, s.Paths(id).Disk, 2<<30); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(qemuIO, "-r", "-f", "qcow2", "-c", "read -P 0xa5 1536M 4k", s.Paths(id).Disk).CombinedOutput(); err != nil {
		t.Fatalf("expanded disk content lost: %v %s", err, out)
	}
	// Source snapshots are stripped by conversion, not accepted into the
	// new running disk. The portable inspector alone tolerates snapshots.
	raw, err = confined(ctx, s.Paths(id).Disk, "info", "--output=json", "-f", "qcow2", s.Paths(id).Disk)
	if err != nil {
		t.Fatal(err)
	}
	var info inspection
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatal(err)
	}
	info.BackingFilename = ""
	info.FullBackingFilename = ""
	if err := info.Check(2 << 30); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RestorePortable(ctx, p, rules); err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 1 {
		t.Fatal("retry duplicated guest")
	}
}
