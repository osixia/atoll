package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/isletimages"
)

// A frozen image no copy took leaves the personal images, only when nothing
// stands on it (ARCHITECTURE.md 12.11).
func TestDiscardFrozen(t *testing.T) {
	space := t.TempDir()
	m := &managedIslets{sessionUID: os.Getuid(), privateSpace: func(string) (string, error) { return space, nil }}
	images := personalImages(space)
	put := func(print, parent string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(images, print), 0o755); err != nil {
			t.Fatal(err)
		}
		files := map[string]string{"reference.qcow2": "disk"}
		if parent != "" {
			files[isletimages.FrozenFile] = `{"parent":"` + parent + `"}`
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(images, print, name), []byte(content), 0o444); err != nil {
				t.Fatal(err)
			}
		}
	}
	image, frozen, above := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	put(image, "")
	put(frozen, image)
	put(above, frozen)
	unused := func(string) bool { return false }
	for name, c := range map[string]struct {
		print string
		used  func(string) bool
	}{
		"an image added":             {image, unused},
		"under another frozen image": {frozen, unused},
		"under an islet":             {above, func(string) bool { return true }},
	} {
		if err := m.discardFrozen("p1", c.print, c.used); err == nil || !isletimages.Has(images, c.print) {
			t.Errorf("%s: removed, %v", name, err)
		}
	}
	for _, print := range []string{above, frozen} {
		if err := m.discardFrozen("p1", print, unused); err != nil || isletimages.Has(images, print) {
			t.Fatalf("%s kept: %v", print, err)
		}
	}
}
