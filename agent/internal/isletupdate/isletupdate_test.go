package isletupdate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

func manifest(publisher, islet, version, sha string, size int64) []byte {
	return []byte(`{"format":3,"name":"Internet","version":"` + version + `","system":"linux","architecture":"amd64","created":"2026-11-01T10:00:00Z","publisher":{"id":"` + publisher + `","islet":"` + islet + `"},"disk":{"size":` + strconv.FormatInt(size, 10) + `,"capacity":1073741824,"sha256":"` + sha + `"},"wishes":{"memoryMiB":1024,"cpus":1,"screens":1,"ephemeral":true}}`)
}

var zero = strings.Repeat("0", 64)

// Another version replaces an islet in its state of base only: the one the
// catalog names, signed by a key admitted, for the same islet of the same
// publisher; never another, another islet, nor an islet used.
func TestCheck(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	keys := []isletfile.Key{{Publisher: "osixia", Public: public}}
	entry := envlist.Entry{ID: "islet-1", PublisherKey: hex.EncodeToString(public), Islet: true, Publisher: "osixia", PublisherIslet: "internet", Version: "3f9a1c2b7d04", Ephemeral: true}
	good := manifest("osixia", "internet", "7b2e4d6f8a10", zero, 1)
	if m, err := Check(entry, good, isletfile.Sign(good, private), keys, "7b2e4d6f8a10"); err != nil || m.Version != "7b2e4d6f8a10" {
		t.Fatalf("the version offered refused: %v", err)
	}
	signed := func(version string) ([]byte, []byte) {
		m := manifest("osixia", "internet", version, zero, 1)
		return m, isletfile.Sign(m, private)
	}
	same, sameSig := signed("3f9a1c2b7d04")
	another, anotherSig := signed("000000000001")
	debian := manifest("osixia", "debian", "7b2e4d6f8a10", zero, 1)
	for name, c := range map[string]struct {
		entry     envlist.Entry
		manifest  []byte
		signature []byte
		want      error
	}{
		"used":        {envlist.Entry{ID: "islet-1", Islet: true, Publisher: "osixia", PublisherIslet: "internet", Version: "3f9a1c2b7d04"}, good, isletfile.Sign(good, private), ErrNotInBaseState},
		"unsigned":    {entry, good, nil, ErrUnverified},
		"same":        {entry, same, sameSig, ErrNotOffered},
		"not offered": {entry, another, anotherSig, ErrNotOffered},
		"other islet": {entry, debian, isletfile.Sign(debian, private), ErrOtherIslet},
	} {
		if _, err := Check(c.entry, c.manifest, c.signature, keys, "7b2e4d6f8a10"); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if _, err := Check(entry, same, sameSig, keys, "3f9a1c2b7d04"); !errors.Is(err, ErrNotOffered) {
		t.Errorf("the version it has: %v", err)
	}
	both := append(keys, isletfile.Key{Publisher: "osixia", Public: other.Public().(ed25519.PublicKey)})
	if _, err := Check(entry, good, isletfile.Sign(good, other), both, "7b2e4d6f8a10"); !errors.Is(err, ErrUnverified) {
		t.Errorf("manifest signed by another admitted key: %v", err)
	}
	legacy := entry
	legacy.PublisherKey = ""
	if _, err := Check(legacy, good, isletfile.Sign(good, private), keys, "7b2e4d6f8a10"); !errors.Is(err, ErrUnverified) {
		t.Errorf("entry without an original key: %v", err)
	}
	// Signed by a key not admitted, or for another publisher: refused.
	if _, err := Check(entry, good, isletfile.Sign(good, other), keys, "7b2e4d6f8a10"); err == nil {
		t.Error("a key not admitted")
	}
	stranger := manifest("someone", "internet", "7b2e4d6f8a10", zero, 1)
	if _, err := Check(entry, stranger, isletfile.Sign(stranger, private), keys, "7b2e4d6f8a10"); err == nil {
		t.Error("a key speaking for another publisher")
	}
}

// signedCatalog is a catalog of osixia, its internet at two versions, the
// first tagged stable.
func signedCatalog(t *testing.T, key ed25519.PrivateKey, publisher string) ([]byte, []byte) {
	t.Helper()
	sum := strings.Repeat("a", 64)
	item := func(version string, tags ...string) catalog.Item {
		return catalog.Item{ID: "internet", Islet: "internet", Name: "Internet", Version: version, System: "linux", Architecture: "amd64", Size: 1, SHA256: sum, Tags: tags,
			Parts: []catalog.Part{{Size: 1, SHA256: sum, URLs: []string{"internet-" + version + ".atoll"}}}}
	}
	c := catalog.Catalog{Format: catalog.Format, Publisher: publisher, Name: "Osixia", Generated: time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC),
		Items: []catalog.Item{item("111111111111", "stable"), item("222222222222")}}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return raw, catalog.Sign(raw, key)
}

// The version offered is the one the tag names in the catalog of the
// publisher, signed: an older version too, when the publisher tagged it so.
func TestOffered(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	keys := []isletfile.Key{{Publisher: "osixia", Public: public}}
	entry := envlist.Entry{ID: "islet-1", PublisherKey: hex.EncodeToString(public), Islet: true, Publisher: "osixia", PublisherIslet: "internet", Version: "222222222222", Ephemeral: true}
	raw, sig := signedCatalog(t, private, "osixia")
	if v, _, err := Offered(entry, raw, sig, keys, "stable"); err != nil || v != "111111111111" {
		t.Fatalf("stable: %q %v", v, err)
	}
	if _, _, err := Offered(entry, raw, sig, keys, catalog.Latest); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("latest, which it has: %v", err)
	}
	if _, _, err := Offered(entry, raw, sig, keys, "test"); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("a tag absent: %v", err)
	}
	if _, _, err := Offered(entry, raw, catalog.Sign(raw, other), keys, "stable"); err == nil {
		t.Fatal("a catalog signed by a key not admitted")
	}
	stranger, strangerSig := signedCatalog(t, private, "someone")
	if _, _, err := Offered(entry, stranger, strangerSig, []isletfile.Key{{Publisher: "someone", Public: public}}, "stable"); !errors.Is(err, ErrUnverified) {
		t.Fatalf("the catalog of another publisher: %v", err)
	}
	used := entry
	used.Ephemeral = false
	if _, _, err := Offered(used, raw, sig, keys, "stable"); !errors.Is(err, ErrNotInBaseState) {
		t.Fatalf("an islet used: %v", err)
	}
}

// A catalog older than the one that gave the islet its version, still
// signed, offers nothing, renewal included; the same one or a newer does,
// and so does any while the islet has no date yet (ARCHITECTURE.md 12.9).
func TestOfferedRefusesOlderCatalog(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	keys := []isletfile.Key{{Publisher: "osixia", Public: public}}
	entry := envlist.Entry{ID: "islet-1", PublisherKey: hex.EncodeToString(public), Islet: true, Publisher: "osixia", PublisherIslet: "internet", Version: "222222222222", Ephemeral: true}
	raw, sig := signedCatalog(t, private, "osixia")
	generated := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
	if v, at, err := Offered(entry, raw, sig, keys, "stable"); err != nil || v != "111111111111" || !at.Equal(generated) {
		t.Fatalf("no date yet: %q %v %v", v, at, err)
	}
	entry.CatalogGenerated = generated.Unix()
	if v, _, err := Offered(entry, raw, sig, keys, "stable"); err != nil || v != "111111111111" {
		t.Fatalf("the same catalog: %q %v", v, err)
	}
	entry.CatalogGenerated = generated.Unix() + 1
	if _, _, err := Offered(entry, raw, sig, keys, "stable"); !errors.Is(err, ErrOlderCatalog) {
		t.Fatalf("an older catalog: %v", err)
	}
	used := entry
	used.Ephemeral = false
	if _, _, err := OfferedRenewal(used, raw, sig, keys, "stable"); !errors.Is(err, ErrOlderCatalog) {
		t.Fatalf("an older catalog for a renewal: %v", err)
	}
}

// The disk is the one of the manifest by its size and print, a regular
// file never reached through a link.
func TestDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "disk.qcow2")
	data := []byte("the disk")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	m := isletfile.Manifest{Disk: isletfile.Disk{Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}}
	if err := Disk(path, m, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	if Disk(path, m, os.Getuid()+1) != ErrDisk || Disk(path, m, -1) != ErrDisk {
		t.Fatal("a file of another account read")
	}
	link := filepath.Join(dir, "link")
	_ = os.Symlink(path, link)
	other := m
	other.Disk.SHA256 = zero
	bigger := m
	bigger.Disk.Size++
	for name, c := range map[string]struct {
		path string
		m    isletfile.Manifest
	}{"link": {link, m}, "print": {path, other}, "size": {path, bigger}, "folder": {dir, m}, "missing": {filepath.Join(dir, "none"), m}} {
		if Disk(c.path, c.m, os.Getuid()) != ErrDisk {
			t.Errorf("%s accepted", name)
		}
	}
}

// The parent of a layer: an islet signed by a key admitted, whose disk is
// the one the layer names.
func TestCheckParent(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	keys := []isletfile.Key{{Publisher: "osixia", Public: public}}
	sha := strings.Repeat("a", 64)
	base := []byte(`{"format":3,"name":"Debian","version":"2026.11.2","system":"linux","architecture":"amd64","created":"2026-11-01T10:00:00Z","publisher":{"id":"osixia","islet":"debian"},"disk":{"size":1,"capacity":1073741824,"sha256":"` + sha + `"},"wishes":{"memoryMiB":1024,"cpus":1,"screens":1}}`)
	layer := isletfile.Manifest{Architecture: "amd64", From: &isletfile.Parent{SHA256: sha, Capacity: 1073741824}}
	if _, err := CheckParent(layer, base, isletfile.Sign(base, private), keys); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckParent(layer, base, nil, keys); !errors.Is(err, ErrUnverified) {
		t.Errorf("unsigned parent: %v", err)
	}
	other := layer
	other.From = &isletfile.Parent{SHA256: zero, Capacity: 1073741824}
	if _, err := CheckParent(other, base, isletfile.Sign(base, private), keys); !errors.Is(err, ErrNotTheParent) {
		t.Errorf("another parent: %v", err)
	}
	if _, err := CheckParent(isletfile.Manifest{}, base, isletfile.Sign(base, private), keys); !errors.Is(err, ErrNotTheParent) {
		t.Errorf("an islet whole: %v", err)
	}
}

func TestOfferedIgnoresOtherArchitecture(t *testing.T) {
	public, key, _ := ed25519.GenerateKey(nil)
	raw, _ := signedCatalog(t, key, "osixia")
	var c catalog.Catalog
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	arm := c.Items[0]
	arm.Architecture = "arm64"
	arm.Version = "333333333333"
	c.Items = append(c.Items, arm)
	raw, _ = json.Marshal(c)
	keys := []isletfile.Key{{Publisher: "osixia", Public: public}}
	entry := envlist.Entry{ID: "islet-1", PublisherKey: hex.EncodeToString(public), Islet: true, Publisher: "osixia", PublisherIslet: "internet", Version: "222222222222", Ephemeral: true}
	if v, _, err := Offered(entry, raw, catalog.Sign(raw, key), keys, "stable"); err != nil || v != "111111111111" {
		t.Fatalf("stable: %q %v", v, err)
	}
	if _, _, err := Offered(entry, raw, catalog.Sign(raw, key), keys, catalog.Latest); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("another architecture offered: %v", err)
	}
}

func TestARMUpdatesKeepArchitecture(t *testing.T) {
	public, key, _ := ed25519.GenerateKey(nil)
	keys := []isletfile.Key{{Publisher: "osixia", Public: public}}
	entry := envlist.Entry{ID: "islet-1", PublisherKey: hex.EncodeToString(public), Islet: true, Publisher: "osixia", PublisherIslet: "internet", Version: "1", Ephemeral: true, Architecture: "arm64", System: "linux"}
	native := manifest("osixia", "internet", "2", zero, 1)
	if _, err := Check(entry, native, isletfile.Sign(native, key), keys, "2"); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("native substituted: %v", err)
	}
	arm := []byte(strings.ReplaceAll(string(native), `"architecture":"amd64"`, `"architecture":"arm64"`))
	if _, err := Check(entry, arm, isletfile.Sign(arm, key), keys, "2"); err != nil {
		t.Fatalf("ARM update refused: %v", err)
	}
}
