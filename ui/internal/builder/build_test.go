package builder

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/isletfile"
)

func writeRecipe(t *testing.T, recipe string) string {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, RecipeFile), []byte(recipe), 0o644)
	os.WriteFile(filepath.Join(dir, setupFile), []byte("#!/bin/bash\n"), 0o755)
	return dir
}

const baseRecipe = `{"id": "debian", "name": "Debian", "tags": ["13"], "system": "linux",
	"source": {"url": "https://cloud.debian.org/images/cloud/trixie/x/debian-13-generic-amd64.qcow2", "sha512": "` + "%s" + `"}}`

// A recipe is read strictly: one start, a print, an identifier, tags.
func TestReadRecipe(t *testing.T) {
	good := strings.Replace(baseRecipe, "%s", strings.Repeat("a", 128), 1)
	if r, err := ReadRecipe(writeRecipe(t, good)); err != nil || r.ID != "debian" {
		t.Fatalf("%+v %v", r, err)
	}
	for name, recipe := range map[string]string{
		"no print":      strings.Replace(baseRecipe, "%s", "", 1),
		"short print":   strings.Replace(baseRecipe, "%s", "abc", 1),
		"http":          strings.Replace(strings.Replace(baseRecipe, "%s", strings.Repeat("a", 128), 1), "https://", "http://", 1),
		"unknown field": strings.Replace(good, `"system"`, `"extra": 1, "system"`, 1),
		"storage":       strings.Replace(good, `"system"`, `"storage": "personal", "system"`, 1),
		"windows":       strings.Replace(good, `"linux"`, `"windows"`, 1),
		"both starts":   strings.Replace(good, `"tags"`, `"from": "autre", "tags"`, 1),
		"id":            strings.Replace(good, `"debian"`, `"Debian 13"`, 1),
		"latest tag":    strings.Replace(good, `["13"]`, `["latest"]`, 1),
		"tag twice":     strings.Replace(good, `["13"]`, `["13", "13"]`, 1),
	} {
		if _, err := ReadRecipe(writeRecipe(t, recipe)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	dir := writeRecipe(t, good)
	os.Remove(filepath.Join(dir, setupFile))
	if _, err := ReadRecipe(dir); err == nil {
		t.Error("a recipe without setup.sh accepted")
	}
	// From another islet, by its tag or its latest.
	for from, tag := range map[string]string{"debian:13": "13", "debian": "latest"} {
		r, err := ReadRecipe(writeRecipe(t, `{"id": "perso", "name": "Perso", "system": "linux", "from": "`+from+`"}`))
		if err != nil || r.fromID() != "debian" || r.fromTag() != tag {
			t.Errorf("%s: %+v %v", from, r, err)
		}
	}
	for _, from := range []string{"Debian", "debian:", "perso", "debian:13:2"} {
		if _, err := ReadRecipe(writeRecipe(t, `{"id": "perso", "name": "Perso", "system": "linux", "from": "`+from+`"}`)); err == nil {
			t.Errorf("from %q accepted", from)
		}
	}
}

const windowsRecipe = `{"id": "windows-11", "name": "Windows 11", "system": "windows",
	"source": {"url": "https://example.org/windows.iso", "sha256": "` + "%s" + `"},
	"drivers": {"url": "https://example.org/virtio-win.iso", "sha256": "` + "%s" + `"}}`

// A Windows recipe starts from its two discs, with setup.ps1, never from
// another islet.
func TestWindowsRecipe(t *testing.T) {
	good := strings.ReplaceAll(windowsRecipe, "%s", strings.Repeat("b", 64))
	dir := writeRecipe(t, good)
	if _, err := ReadRecipe(dir); err == nil {
		t.Fatal("a Windows recipe without setup.ps1 accepted")
	}
	os.WriteFile(filepath.Join(dir, windowsSetupFile), []byte("exit 0\n"), 0o644)
	if r, err := ReadRecipe(dir); err != nil || r.setupFile() != windowsSetupFile {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := RecipePrint(dir); err != nil {
		t.Fatal(err)
	}
	for name, recipe := range map[string]string{
		"no drivers": strings.Replace(good, `"drivers"`, `"other"`, 1),
		"from":       strings.Replace(good, `"system"`, `"from": "debian", "system"`, 1),
		"bad print":  strings.Replace(good, strings.Repeat("b", 64), "c", 1),
	} {
		dir := writeRecipe(t, recipe)
		os.WriteFile(filepath.Join(dir, windowsSetupFile), []byte("exit 0\n"), 0o644)
		if _, err := ReadRecipe(dir); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	linux := strings.Replace(strings.Replace(baseRecipe, "%s", strings.Repeat("a", 128), 1), `"system"`, `"drivers": {"url": "https://example.org/v.iso", "sha256": "`+strings.Repeat("b", 64)+`"}, "system"`, 1)
	if _, err := ReadRecipe(writeRecipe(t, linux)); err == nil {
		t.Error("drivers for Linux accepted")
	}
}

// The seed of Windows: its answers, the scripts of the build and the setup.
func TestWindowsSeed(t *testing.T) {
	recipe := filepath.Join(t.TempDir(), "windows-11")
	os.MkdirAll(recipe, 0o755)
	os.WriteFile(filepath.Join(recipe, windowsSetupFile), []byte("exit 0\n"), 0o644)
	seed, err := (&Store{}).seed(recipe, Recipe{ID: "windows-11", System: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(seed)
	answers, _ := os.ReadFile(filepath.Join(seed, "autounattend.xml"))
	for _, want := range []string{"<UILanguage>fr-FR</UILanguage>", `D:\viostor\w11\amd64`, "<Name>atoll-build</Name>", "osixia-atoll-build.ps1 build"} {
		if !strings.Contains(string(answers), want) {
			t.Errorf("no %q in the answers", want)
		}
	}
	for _, name := range []string{"osixia-atoll-build.ps1", "osixia-atoll-oobe.xml", windowsSetupFile, "files"} {
		if _, err := os.Stat(filepath.Join(seed, name)); err != nil {
			t.Error(err)
		}
	}
}

// The end the guest says is its last marker, even cut across writes.
func TestMarkers(t *testing.T) {
	m := &markers{w: io.Discard}
	m.Write([]byte("== Recette\nATOLL-BUILD-FAI"))
	m.Write([]byte("LED\nencore\n"))
	if m.result() != buildFailed {
		t.Fatalf("%q", m.result())
	}
	m.Write([]byte("ATOLL-BUILD-OK"))
	if m.result() != buildOK {
		t.Fatalf("%q", m.result())
	}
}

// The files of a recipe are copied, never a link.
func TestCopyFiles(t *testing.T) {
	from, to := t.TempDir(), filepath.Join(t.TempDir(), "files")
	os.MkdirAll(filepath.Join(from, "etc"), 0o755)
	os.WriteFile(filepath.Join(from, "etc", "motd"), []byte("bonjour"), 0o644)
	var total int64
	if err := copyFiles(from, to, &total); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(to, "etc", "motd")); string(b) != "bonjour" || total != 7 {
		t.Fatalf("%q %d", b, total)
	}
	os.Symlink("/etc/shadow", filepath.Join(from, "shadow"))
	if err := copyFiles(from, filepath.Join(t.TempDir(), "files"), new(int64)); err == nil {
		t.Fatal("a link copied")
	}
	// The files of a recipe and those it shares, within one bound.
	full := int64(maxSeed - 3)
	if err := copyFiles(filepath.Join(from, "etc"), filepath.Join(t.TempDir(), "common"), &full); err == nil {
		t.Fatal("over the bound")
	}
}

// The seed holds the files of the recipe and the common/ next to it.
func TestSeedCommon(t *testing.T) {
	project := t.TempDir()
	recipe := filepath.Join(project, "debian-13")
	os.MkdirAll(filepath.Join(recipe, "files"), 0o755)
	os.WriteFile(filepath.Join(recipe, "setup.sh"), []byte("true\n"), 0o644)
	os.WriteFile(filepath.Join(recipe, "files", "a"), []byte("a"), 0o644)
	os.MkdirAll(filepath.Join(project, "common", "plymouth"), 0o755)
	os.WriteFile(filepath.Join(project, "common", "plymouth", "theme"), []byte("t"), 0o644)
	seed, err := (&Store{}).seed(recipe+"/", Recipe{ID: "debian-13"})
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(seed)
	if b, _ := os.ReadFile(filepath.Join(seed, "files", "a")); string(b) != "a" {
		t.Fatalf("files: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(seed, "common", "plymouth", "theme")); string(b) != "t" {
		t.Fatalf("common: %q", b)
	}
}

// An ephemeral recipe makes an islet that starts afresh, without backups.
func TestEphemeralManifest(t *testing.T) {
	m := manifest(Project{Name: "Internet", System: "linux", MemoryMiB: 3072, CPUs: 4, Screens: 1, Ephemeral: true}, PackOptions{Version: "1"})
	if !m.Wishes.Ephemeral || m.Wishes.Backups {
		t.Fatalf("%+v", m.Wishes)
	}
	if m := manifest(Project{Name: "Debian", System: "linux", Screens: 1}, PackOptions{Version: "1"}); m.Wishes.Ephemeral || !m.Wishes.Backups {
		t.Fatalf("%+v", m.Wishes)
	}
}

// What the recipe keeps the person from doing goes to the file.
func TestLimitsManifest(t *testing.T) {
	limits := isletfile.Limits{NoReset: true, NoRemoval: true}
	if m := manifest(Project{Name: "Internet", System: "linux", Screens: 1, Limits: limits}, PackOptions{Version: "1"}); m.Wishes.Limits != limits {
		t.Fatalf("%+v", m.Wishes)
	}
	var r Recipe
	if err := json.Unmarshal([]byte(`{"noReset":true,"noRemoval":true}`), &r); err != nil || r.Limits != limits {
		t.Fatalf("%+v, %v", r, err)
	}
}
