package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/installmedia"
)

func putCatalogFile(t *testing.T, dir, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
		t.Fatal(err)
	}
}

// The selected islet has two parts. The other exists only online.
func testMirror(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	it := catalog.Item{ID: "internet", Name: "Internet", Version: "1", System: "linux", Architecture: "amd64", Size: int64(2 * len(body)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(body+body)))}
	for _, name := range []string{"internet.atoll.0", "internet.atoll.1"} {
		it.Parts = append(it.Parts, catalog.Part{URLs: []string{name}, Size: int64(len(body)), SHA256: sum})
		putCatalogFile(t, dir, name, []byte(body))
	}
	other := it
	other.ID = "bureau"
	other.Parts = []catalog.Part{{URLs: []string{"bureau.atoll"}, Size: other.Size, SHA256: other.SHA256}}
	raw, err := json.Marshal(catalog.Catalog{Format: catalog.Format, Publisher: "osixia", Name: "Test", Generated: time.Now(), Items: []catalog.Item{it, other}})
	if err != nil {
		t.Fatal(err)
	}
	putCatalogFile(t, dir, catalog.File, raw)
	putCatalogFile(t, dir, catalog.SignatureFile, catalog.Sign(raw, private))
	putCatalogFile(t, dir, catalog.PublicFile, []byte(hex.EncodeToString(public)))
	putCatalogFile(t, dir, "autre.atoll", []byte("absent du catalogue"))
}

func TestCatalogSources(t *testing.T) {
	key, iso, data := t.TempDir(), t.TempDir(), t.TempDir()
	testMirror(t, key, "key")
	testMirror(t, filepath.Join(iso, "a"), "iso")
	var s catalogSources
	defer s.close()
	for _, dir := range []string{key, iso} {
		if err := s.scan(dir); err != nil {
			t.Fatal(err)
		}
	}
	var last uint32
	if err := s.keep(t.Context(), data, func(p uint32) { last = p }); err != nil {
		t.Fatal(err)
	}
	if last != 95 {
		t.Fatal(last)
	}
	for i, body := range []string{"key", "iso"} {
		dir := filepath.Join(data, installmedia.OrganizationDataDir, installmedia.OrganizationCatalogsDir, fmt.Sprintf("%02d", i))
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 4 {
			t.Fatal(entries, err)
		}
		for _, name := range []string{"internet.atoll.0", "internet.atoll.1"} {
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || string(b) != body {
				t.Fatal(name, err)
			}
		}
		for _, name := range []string{catalog.File, catalog.SignatureFile} {
			got, err := os.ReadFile(filepath.Join(dir, name))
			want, readErr := os.ReadFile(filepath.Join([]string{key, filepath.Join(iso, "a")}[i], name))
			if err != nil || readErr != nil || string(got) != string(want) {
				t.Fatal(name, err, readErr)
			}
		}
	}
}

func TestCatalogFailureLeavesNothing(t *testing.T) {
	for _, failure := range []string{"removed", "replaced", "damaged", "link", "missing"} {
		t.Run(failure, func(t *testing.T) {
			dir, data, sys := t.TempDir(), t.TempDir(), t.TempDir()
			testMirror(t, dir, "abc")
			seq := filepath.Join(sys, "diskseq")
			putCatalogFile(t, sys, "diskseq", []byte("1"))
			s := catalogSources{sequences: map[string]int64{seq: 1}}
			defer s.close()
			if err := s.scan(dir); err != nil {
				t.Fatal(err)
			}
			name := "internet.atoll.0"
			switch failure {
			case "damaged":
				putCatalogFile(t, dir, name, []byte("xyz"))
			case "link", "missing":
				path := filepath.Join(dir, name)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if failure == "link" {
					if err := os.Symlink("internet.atoll.1", path); err != nil {
						t.Fatal(err)
					}
				}
			}
			err := s.keep(t.Context(), data, func(uint32) {
				switch failure {
				case "removed":
					if err := os.Remove(seq); err != nil && !os.IsNotExist(err) {
						t.Fatal(err)
					}
				case "replaced":
					putCatalogFile(t, sys, "diskseq", []byte("2"))
				}
			})
			if err == nil {
				t.Fatal("published incomplete copy")
			}
			entries, err := os.ReadDir(filepath.Join(data, installmedia.OrganizationDataDir))
			if err != nil || len(entries) != 0 {
				t.Fatal(entries, err)
			}
		})
	}
}

func TestRejectInvalidCatalogSource(t *testing.T) {
	for _, name := range []string{catalog.File, catalog.SignatureFile, catalog.PublicFile, "internet.atoll.1"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			testMirror(t, dir, "abc")
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			if name != "internet.atoll.1" {
				putCatalogFile(t, dir, name, []byte("changed"))
			}
			var s catalogSources
			defer s.close()
			if err := s.scan(dir); err == nil {
				t.Fatal("invalid source accepted")
			}
		})
	}
}

func TestCatalogLimitAcrossMedia(t *testing.T) {
	var s catalogSources
	defer s.close()
	key := t.TempDir()
	for i := range installmedia.MaxKeptCatalogs {
		testMirror(t, filepath.Join(key, fmt.Sprint(i)), "key")
	}
	if err := s.scan(key); err != nil || len(s.copies) != installmedia.MaxKeptCatalogs {
		t.Fatal(err, len(s.copies))
	}
	iso := t.TempDir()
	testMirror(t, iso, "iso")
	if err := s.scan(iso); err == nil {
		t.Fatal("too many catalogues accepted")
	}
}
