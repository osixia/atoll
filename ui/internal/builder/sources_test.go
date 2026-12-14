package builder

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

func readAll(t *testing.T, src isletSource) ([]byte, error) {
	t.Helper()
	r, err := src.open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// A file in parts reads as one, in the order of their numbers; a missing
// number, one written otherwise or too many refuse it; the whole file, when
// there, is read instead.
func TestIsletParts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "debian.atoll")
	whole := []byte("0123456789abcdefghij")
	for i, part := range [][]byte{whole[:7], whole[7:14], whole[14:]} {
		if err := os.WriteFile(fmt.Sprintf("%s.%d", path, i), part, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(dir, "debian.atoll.sha256"), []byte("ignored"), 0o600)
	if !hasIslet(path) {
		t.Fatal("parts not seen")
	}
	if b, err := readAll(t, isletSource{path: path}); err != nil || !bytes.Equal(b, whole) {
		t.Fatalf("parts read %q, %v", b, err)
	}
	if hasIslet(filepath.Join(dir, "ubuntu.atoll")) {
		t.Fatal("an absent file seen")
	}

	os.Rename(path+".1", path+".3")
	if _, err := readAll(t, isletSource{path: path}); err == nil {
		t.Fatal("a missing part accepted")
	}
	os.Rename(path+".3", path+".01")
	if _, err := readAll(t, isletSource{path: path}); err == nil {
		t.Fatal("a part numbered 01 accepted")
	}
	os.Rename(path+".01", path+".1")
	os.WriteFile(fmt.Sprintf("%s.%d", path, catalog.MaxParts), nil, 0o600)
	if _, err := readAll(t, isletSource{path: path}); err == nil {
		t.Fatal("too many parts accepted")
	}

	os.WriteFile(path, []byte("whole"), 0o600)
	if b, err := readAll(t, isletSource{path: path}); err != nil || string(b) != "whole" {
		t.Fatalf("whole file not preferred: %q, %v", b, err)
	}
}

// keep lays an image out in root as Atoll keeps it, signed by key unless
// nil, and gives its print.
func keep(t *testing.T, root string, m isletfile.Manifest, disk []byte, key ed25519.PrivateKey) string {
	t.Helper()
	sum := sha256.Sum256(disk)
	print := hex.EncodeToString(sum[:])
	m.Format, m.System, m.Architecture = isletfile.Format, "linux", "amd64"
	m.Wishes = isletfile.Wishes{MemoryMiB: 1024, CPUs: 1, Screens: 1}
	m.Disk = isletfile.Disk{Size: int64(len(disk)), Capacity: 1 << 30, SHA256: print}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, print)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, parentManifest), raw, 0o444)
	os.WriteFile(filepath.Join(dir, parentDisk), disk, 0o444)
	if key != nil {
		os.WriteFile(filepath.Join(dir, parentSignature), isletfile.Sign(raw, key), 0o444)
	}
	return print
}

// The image an islet starts from is found among those kept only signed by
// a key known for its publisher, under its own print, by its name and its
// tag; several left to choose refuse; read, it is the file it came from.
func TestKeptIslets(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	keys := []isletfile.Key{{Publisher: "osixia", Public: public}}
	common, personal := t.TempDir(), t.TempDir()
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	islet := func(version string, created time.Time) isletfile.Manifest {
		return isletfile.Manifest{Name: "Debian", Version: version, Created: created, Publisher: &isletfile.Publisher{ID: "osixia", Islet: "debian"}}
	}

	// Unsigned, signed by an unknown key, of another islet, under another
	// print, or through a link: none.
	keep(t, common, islet("aaaaaaaaaaaa", day), []byte("unsigned"), nil)
	keep(t, common, islet("bbbbbbbbbbbb", day), []byte("unknown key"), other)
	keep(t, common, isletfile.Manifest{Name: "Ubuntu", Version: "cccccccccccc", Created: day, Publisher: &isletfile.Publisher{ID: "osixia", Islet: "ubuntu"}}, []byte("ubuntu"), private)
	elsewhere := t.TempDir()
	moved := keep(t, elsewhere, islet("dddddddddddd", day), []byte("moved"), private)
	os.Rename(filepath.Join(elsewhere, moved), filepath.Join(common, "0000000000000000000000000000000000000000000000000000000000000000"))
	linked := keep(t, elsewhere, islet("eeeeeeeeeeee", day), []byte("linked"), private)
	os.Symlink(filepath.Join(elsewhere, linked), filepath.Join(personal, linked))
	if found := keptIslets([]string{personal, common}, "debian", keys); len(found) != 0 {
		t.Fatalf("found %v", found)
	}
	if _, err := chooseKept(nil, "debian", catalog.Latest); !os.IsNotExist(err) {
		t.Fatalf("none kept: %v", err)
	}

	// One kept, as Atoll keeps it: the file it came from, its disk checked
	// when read.
	first := keep(t, common, islet("111111111111", day), []byte("debian 13"), private)
	found := keptIslets([]string{personal, common}, "debian", keys)
	k, err := chooseKept(found, "debian", "13")
	if err != nil || filepath.Base(k.dir) != first {
		t.Fatalf("one kept: %v, %v", k, err)
	}
	r, err := isletSource{path: k.dir, kept: true}.open()
	if err != nil {
		t.Fatal(err)
	}
	file, err := isletfile.Open(r, keys)
	if err != nil || !file.Verified {
		t.Fatalf("kept image read: %v", err)
	}
	if b, err := io.ReadAll(file.Disk()); err != nil || string(b) != "debian 13" || file.Finish() != nil {
		t.Fatalf("disk read %q, %v", b, err)
	}
	r.Close()
	if m, err := fileManifest(isletSource{path: k.dir, kept: true}); err != nil || m.Disk.SHA256 != first {
		t.Fatalf("manifest of a kept image: %v", err)
	}

	// The same in the space of the person counts once; a second version:
	// latest is the last made, a version by its name, another tag refused.
	keep(t, personal, islet("111111111111", day), []byte("debian 13"), private)
	second := keep(t, personal, islet("222222222222", day.Add(time.Hour)), []byte("debian 13 again"), private)
	found = keptIslets([]string{personal, common}, "debian", keys)
	if len(found) != 2 {
		t.Fatalf("found %d", len(found))
	}
	if k, err := chooseKept(found, "debian", catalog.Latest); err != nil || filepath.Base(k.dir) != second {
		t.Fatalf("latest: %v", err)
	}
	if k, err := chooseKept(found, "debian", "111111111111"); err != nil || filepath.Base(k.dir) != first {
		t.Fatalf("version: %v", err)
	}
	if _, err := chooseKept(found, "debian", "13"); err == nil {
		t.Fatal("a tag of a catalog chosen without it")
	}
	// Of two publishers, latest is not chosen.
	two := append(found, keptIslet{dir: "x", m: isletfile.Manifest{Version: "333333333333", Created: day.Add(2 * time.Hour), Publisher: &isletfile.Publisher{ID: "other", Islet: "debian"}}})
	if _, err := chooseKept(two, "debian", catalog.Latest); err == nil {
		t.Fatal("latest of two publishers chosen")
	}

	// A disk changed after it was kept is refused when read.
	os.Chmod(filepath.Join(common, first, parentDisk), 0o644)
	os.WriteFile(filepath.Join(common, first, parentDisk), []byte("debian 13 changed"), 0o444)
	r, _ = isletSource{path: filepath.Join(common, first), kept: true}.open()
	defer r.Close()
	if file, err := isletfile.Open(r, keys); err == nil {
		if _, err := io.Copy(io.Discard, file.Disk()); err == nil && file.Finish() == nil {
			t.Fatal("a changed disk accepted")
		}
	}
}

// The islet a layer stands on is found by the print of its disk among the
// files of the folder, whole or in parts, else among those kept.
func TestSourceOfDisk(t *testing.T) {
	out, kept := t.TempDir(), t.TempDir()
	m := isletfile.Manifest{Format: isletfile.Format, Name: "Debian", Version: "2026.12", System: "linux", Architecture: "amd64",
		Created: time.Now().UTC().Truncate(time.Second), Wishes: isletfile.Wishes{MemoryMiB: 1024, CPUs: 1, Screens: 1}}
	writeIslet(t, filepath.Join(out, "debian.atoll"), m, []byte("in parts"))
	os.Rename(filepath.Join(out, "debian.atoll"), filepath.Join(out, "debian.atoll.0"))
	print := func(b string) string { s := sha256.Sum256([]byte(b)); return hex.EncodeToString(s[:]) }
	if src, err := sourceOfDisk(out, []string{kept}, print("in parts")); err != nil || src != (isletSource{path: filepath.Join(out, "debian.atoll")}) {
		t.Fatalf("in parts: %v, %v", src, err)
	}
	keep(t, kept, m, []byte("kept"), nil)
	if src, err := sourceOfDisk(out, []string{kept}, print("kept")); err != nil || !src.kept {
		t.Fatalf("kept: %v, %v", src, err)
	}
	if _, err := sourceOfDisk(out, []string{kept}, print("absent")); err == nil {
		t.Fatal("an absent islet found")
	}
	if _, err := sourceOfDisk(out, []string{kept}, "../x"); err == nil {
		t.Fatal("a path found")
	}
}
