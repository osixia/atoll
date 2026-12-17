package islets

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/portable"
	"github.com/osixia/atoll/ui/internal/portableimport"
)

func TestPortableCurrentGuestAsksTheAgentForItsDisk(t *testing.T) {
	t.Run("signed", func(t *testing.T) { testPortableCurrentGuest(t, true) })
	t.Run("unsigned", func(t *testing.T) { testPortableCurrentGuest(t, false) })
}

// The interface makes the new identity of each islet of the import, then
// only asks osixia-atoll-agent to restore it: it neither reads nor writes its
// disk or firmware (ARCHITECTURE.md 8.6).
func testPortableCurrentGuest(t *testing.T, signed bool) {
	if _, err := exec.LookPath(qemuImg); err != nil {
		t.Skip("qemu-img unavailable")
	}
	ctx := context.Background()
	space := t.TempDir()
	work := t.TempDir()
	base := filepath.Join(work, "base.qcow2")
	if out, err := exec.Command(qemuImg, "create", "-f", "qcow2", base, "1G").CombinedOutput(); err != nil {
		t.Fatalf("qemu: %v %s", err, out)
	}
	s, _ := newStore(t)
	s.Dir = filepath.Join(space, "islets")
	s.inspect = nil
	var restored []string
	s.Restore = func(_ context.Context, id string) error {
		restored = append(restored, id)
		return nil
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
	add("islets/islet-99/disk.qcow2", []byte("disk of the source"))
	add("islets/islet-99/islet.json", []byte(`{"id":"islet-99","name":"Mon bureau","memoryMiB":999999}`))
	add("islets/islet-99/uefi-vars.fd", []byte("guest firmware"))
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
	if len(restored) != 1 || restored[0] != id {
		t.Fatalf("restores asked: %v", restored)
	}
	if _, err := os.Stat(filepath.Join(s.Dir, id, "uefi-vars.fd")); !os.IsNotExist(err) {
		t.Fatal("the interface wrote the firmware of the import")
	}
	if _, err := s.RestorePortable(ctx, p, rules); err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 1 || len(restored) != 1 {
		t.Fatal("retry duplicated guest or restore")
	}
}
