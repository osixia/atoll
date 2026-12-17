package system

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/installmedia"
)

func TestWriteUpdateManifest(t *testing.T) {
	secret, public, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := systemPrivateKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := base64.StdEncoding.DecodeString(public)
	if err != nil {
		t.Fatal(err)
	}
	m := installmedia.Manifest{Version: "2026.12.1", OS: OS, Ref: Ref, Commit: strings.Repeat("c", 64), UKIs: map[string]installmedia.UKI{}}
	for _, slot := range Slots {
		m.UKIs[slot] = installmedia.UKI{Name: installmedia.UKIName(m.Version, slot), SHA256: strings.Repeat(slot, 64)}
	}
	doc, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	w := Work{Dir: t.TempDir()}
	// Run install directly in the temporary tree without a build namespace.
	r := &Runner{Root: true, Log: io.Discard}
	if err := writeUpdateManifest(t.Context(), r, w, doc, key); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		data, err := os.ReadFile(w.Host(filepath.Join(InOut, name)))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	got := read(installmedia.ManifestName)
	if !bytes.Equal(got, doc) {
		t.Fatal("published bytes differ from the installation manifest")
	}
	verified, err := installmedia.Verify(bytes.NewReader(got), bytes.NewReader(read(installmedia.SignatureName)), trusted)
	if err != nil || verified.Commit != m.Commit {
		t.Fatal(verified, err)
	}
	t.Run("ISO", func(t *testing.T) {
		if _, err := exec.LookPath("xorriso"); err != nil {
			t.Skip("xorriso unavailable")
		}
		dir := t.TempDir()
		files := filepath.Join(dir, "files")
		if err := os.MkdirAll(filepath.Join(files, installmedia.UKIDir), 0700); err != nil {
			t.Fatal(err)
		}
		for _, u := range m.UKIs {
			if err := os.WriteFile(w.Host(filepath.Join(InOut, u.Name)), []byte(u.Name), 0600); err != nil {
				t.Fatal(err)
			}
		}
		run := func(args ...string) {
			t.Helper()
			if out, err := exec.CommandContext(t.Context(), args[0], args[1:]...).CombinedOutput(); err != nil {
				t.Fatalf("%s: %v: %s", args[0], err, out)
			}
		}
		if err := os.WriteFile(w.Host(filepath.Join(InOut, installmedia.TrustName)), []byte("publication"), 0600); err != nil {
			t.Fatal(err)
		}
		run(copyUpdateFiles(w.Host(InOut), files, m.Version, true)...)
		// Exercise the real ISO 9660 layout with a placeholder boot partition.
		esp := filepath.Join(dir, "esp")
		if err := os.WriteFile(esp, make([]byte, 32768), 0600); err != nil {
			t.Fatal(err)
		}
		image := filepath.Join(dir, "test.iso")
		run(isoCommand(image, files, []isoPartition{{2, "0xef", esp}})...)
		extracted := filepath.Join(dir, "extracted")
		run("xorriso", "-osirrox", "on", "-indev", image, "-extract", "/"+installmedia.UKIDir, extracted)
		for _, name := range []string{installmedia.TrustName, installmedia.ManifestName, installmedia.SignatureName, m.UKIs["a"].Name, m.UKIs["b"].Name} {
			b, err := os.ReadFile(filepath.Join(extracted, name))
			if err != nil || !bytes.Equal(b, read(name)) {
				t.Fatalf("ISO copy of %s: %v", name, err)
			}
		}
	})
}
