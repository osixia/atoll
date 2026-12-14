package portableimport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/contracts/portable"
)

func handoff(t *testing.T) (string, portable.File) {
	t.Helper()
	space := t.TempDir()
	data := []byte("travail à conserver")
	hash := sha256.Sum256(data)
	file := portable.File{Path: "Documents/lettre.txt", Size: int64(len(data)), Print: hex.EncodeToString(hash[:])}
	folder := filepath.Join(space, portable.PackageName)
	if err := os.MkdirAll(filepath.Join(folder, "content", "Documents"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "content", file.Path), data, 0600); err != nil {
		t.Fatal(err)
	}
	descriptor := portable.Package{Format: portable.PackageFormat, PackageID: file.Print, Files: []portable.File{file}}
	raw, _ := json.Marshal(descriptor)
	if err := os.WriteFile(filepath.Join(folder, "manifest.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return space, file
}
func TestRestoreFilesIsIdempotentAndDoesNotOverwrite(t *testing.T) {
	space, file := handoff(t)
	p, err := Open(space)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for range 2 {
		if err := p.RestoreFiles(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(space, file.Path), []byte("autre travail"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.RestoreFiles(context.Background()); err == nil {
		t.Fatal("conflicting work replaced")
	}
	raw, _ := os.ReadFile(filepath.Join(space, file.Path))
	if string(raw) != "autre travail" {
		t.Fatal("existing work lost")
	}
}
func TestRestoreRefusesLinksAndChangedContents(t *testing.T) {
	for _, attack := range []string{"source-link", "destination-link", "modified"} {
		t.Run(attack, func(t *testing.T) {
			space, file := handoff(t)
			outside := t.TempDir()
			switch attack {
			case "source-link":
				source := filepath.Join(space, portable.PackageName, "content", file.Path)
				os.Remove(source)
				if err := os.Symlink(filepath.Join(outside, "secret"), source); err != nil {
					t.Fatal(err)
				}
			case "destination-link":
				if err := os.Symlink(outside, filepath.Join(space, "Documents")); err != nil {
					t.Fatal(err)
				}
			case "modified":
				if err := os.WriteFile(filepath.Join(space, portable.PackageName, "content", file.Path), []byte("faux contenu"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			p, err := Open(space)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if err := p.RestoreFiles(context.Background()); err == nil {
				t.Fatal("attack accepted")
			}
			entries, _ := os.ReadDir(outside)
			if len(entries) != 0 {
				t.Fatal("write escaped destination")
			}
		})
	}
}
