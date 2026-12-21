package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGoLicensesCachedModules(t *testing.T) {
	cache, err := exec.Command("go", "env", "GOMODCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	modules := map[string]string{"rsc.io/qr": "v0.2.0", "google.golang.org/protobuf": "v1.36.12"}
	for path, version := range modules {
		if _, err := os.Stat(filepath.Join(strings.TrimSpace(string(cache)), path+"@"+version)); os.IsNotExist(err) {
			t.Skipf("%s@%s not cached", path, version)
		}
	}
	dest := filepath.Join(t.TempDir(), "licenses")
	if err := goLicenses(modules, dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	for path, version := range modules {
		name := path + "@" + version
		want, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(cache)), name, "LICENSE"))
		if err != nil || !bytes.Contains(got, append([]byte(name+" — LICENSE ===\n"), want...)) {
			t.Fatalf("missing license for %s: %v", name, err)
		}
	}
	if !bytes.HasPrefix(got, []byte("=== Go standard library go")) || !bytes.Contains(got, []byte("google.golang.org/protobuf@v1.36.12 — PATENTS")) {
		t.Fatal("missing standard library or patent notice")
	}
}

func TestGoLicensesLocalCache(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("GOMODCACHE", cache)
	dir := filepath.Join(cache, "example.org", "!app@v1.2.3-!beta")
	if err := os.MkdirAll(filepath.Join(dir, "lib"), 0755); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("NOTICE.txt", "Example notice")
	write("lib/LICENSE", "Embedded license")
	dest := filepath.Join(t.TempDir(), "licenses")
	mods := map[string]string{"example.org/App": "v1.2.3-Beta"}
	for _, bad := range []map[string]string{mods, {"../App": "v1.0.0"}, {"example.org/App": "latest"}, {"example.org/App": "v1.0.0"}} {
		if err := goLicenses(bad, dest); err == nil {
			t.Fatal("accepted", bad)
		}
		if _, err := os.Stat(dest); !os.IsNotExist(err) {
			t.Fatal("incomplete output", err)
		}
	}
	for _, invalid := range []string{"  \n", "binary\x00data", strings.Repeat("x", 1<<20+1)} {
		write("COPYING.md", invalid)
		if err := goLicenses(mods, dest); err == nil {
			t.Fatal("accepted invalid license")
		}
	}
	write("COPYING.md", "Main license")
	var first []byte
	for range 2 {
		if err := goLicenses(mods, dest); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(dest)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{"Example notice", "Embedded license", "Main license", "example.org/App@v1.2.3-Beta"} {
			if !bytes.Contains(got, []byte(text)) {
				t.Fatal("missing", text)
			}
		}
		if first != nil && !bytes.Equal(first, got) {
			t.Fatal("unstable output")
		}
		first = got
	}
}
