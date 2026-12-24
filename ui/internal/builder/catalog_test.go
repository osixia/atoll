package builder

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

func writeIslet(t *testing.T, path string, m isletfile.Manifest, disk []byte) {
	t.Helper()
	sum := sha256.Sum256(disk)
	m.Disk = isletfile.Disk{Size: int64(len(disk)), Capacity: 1 << 30, SHA256: hex.EncodeToString(sum[:])}
	raw, _ := json.Marshal(m)
	var buf bytes.Buffer
	if err := isletfile.Write(&buf, raw, nil, bytes.NewReader(disk), int64(len(disk))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The catalog of a folder lists each file Atoll would read, with the print
// of the whole, signed by the key given, its parts at the mirrors given.
func TestMakeCatalog(t *testing.T) {
	dir := t.TempDir()
	m := isletfile.Manifest{Format: isletfile.Format, Name: "Debian 13 pour Atoll", Version: "2026.11", System: "linux", Architecture: "amd64",
		Created: time.Now().UTC().Truncate(time.Second), Wishes: isletfile.Wishes{MemoryMiB: 1024, CPUs: 1, Screens: 1}}
	writeIslet(t, filepath.Join(dir, "debian-13.atoll"), m, []byte("disk"))
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}
	public, private, _ := ed25519.GenerateKey(nil)
	_, err := MakeCatalog(dir, CatalogOptions{Publisher: "osixia", Name: "Osixia", Key: private, Mirrors: []string{"https://atoll.opensource.osixia.net/islets/"}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, catalog.File))
	sig, _ := os.ReadFile(filepath.Join(dir, catalog.SignatureFile))
	c, err := catalog.Parse(raw, sig, []isletfile.Key{{Publisher: "osixia", Public: public}})
	if err != nil {
		t.Fatal(err)
	}
	file, _ := os.ReadFile(filepath.Join(dir, "debian-13.atoll"))
	sum := sha256.Sum256(file)
	it := c.Items[0]
	if len(c.Items) != 1 || it.ID != "debian-13" || it.Architecture != "amd64" || it.SHA256 != hex.EncodeToString(sum[:]) || it.Disk == "" ||
		len(it.Parts) != 1 || it.Parts[0].URLs[0] != "https://atoll.opensource.osixia.net/islets/debian-13.atoll" {
		t.Fatalf("%+v", c)
	}
	if _, err := MakeCatalog(dir, CatalogOptions{Publisher: "osixia", Name: "Osixia", Key: private, Mirrors: []string{"http://example.org"}}); err == nil {
		t.Fatal("http mirror accepted")
	}
}

// An islet of the catalog carries the name its manifest gives it, by which
// a policy finds it; one without publisher none.
func TestCatalogItemNamesTheIslet(t *testing.T) {
	dir := t.TempDir()
	m := isletfile.Manifest{Format: isletfile.Format, Name: "Internet", Version: "2026.11", System: "linux", Architecture: "amd64",
		Created: time.Now().UTC().Truncate(time.Second), Publisher: &isletfile.Publisher{ID: "osixia", Islet: "internet"}, Wishes: isletfile.Wishes{MemoryMiB: 1024, CPUs: 1, Screens: 1}}
	writeIslet(t, filepath.Join(dir, "web.atoll"), m, []byte("disk"))
	it, err := catalogItem(filepath.Join(dir, "web.atoll"), "", nil)
	if err != nil || it.ID != "web" || it.Islet != "internet" {
		t.Fatalf("%+v %v", it, err)
	}
	// What its file forbids is told, a reset only when it has one.
	m.Wishes.Limits = isletfile.Limits{NoReset: true, NoRemoval: true}
	for backups, want := range map[bool]isletfile.Limits{false: {NoRemoval: true}, true: {NoReset: true, NoRemoval: true}} {
		m.Wishes.Backups = backups
		writeIslet(t, filepath.Join(dir, "limits.atoll"), m, []byte("disk"))
		if it, err := catalogItem(filepath.Join(dir, "limits.atoll"), "", nil); err != nil || it.Limits != want {
			t.Fatalf("limits %+v %v", it.Limits, err)
		}
	}
	m.Wishes.Limits, m.Wishes.Backups = isletfile.Limits{}, false
	m.Publisher = nil
	writeIslet(t, filepath.Join(dir, "plain.atoll"), m, []byte("disk"))
	if it, err := catalogItem(filepath.Join(dir, "plain.atoll"), "", nil); err != nil || it.Islet != "" {
		t.Fatalf("without publisher %+v %v", it, err)
	}
}
