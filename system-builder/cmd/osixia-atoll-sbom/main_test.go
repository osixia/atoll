package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"

	"github.com/osixia/atoll/system-builder/internal/sbom"
)

func TestLinkedModules(t *testing.T) {
	const local = "github.com/osixia/atoll/agent"
	dep := &debug.Module{Path: "example.org/module", Version: "v1.0.0"}
	info := &buildinfo.BuildInfo{GoVersion: runtime.Version(), Main: debug.Module{Path: local, Version: "(devel)"}, Deps: []*debug.Module{dep}}
	i := inventory{libraries: make(map[[3]string]bool), modules: make(map[string]string)}
	if err := i.record(info, "1.2.3"); err != nil {
		t.Fatal(err)
	}
	if !i.libraries[[3]string{"go", local, "1.2.3"}] || len(i.modules) != 1 || i.modules[dep.Path] != dep.Version {
		t.Fatal(i)
	}
	dep.Version = "v1.1.0"
	if err := i.record(info, "1.2.3"); err == nil {
		t.Fatal("different module versions accepted with a single license")
	}
	dep.Replace = &debug.Module{Path: "../local"}
	if err := i.record(info, "1.2.3"); err == nil {
		t.Fatal("unversioned replacement accepted")
	}
}

func TestPackageInventory(t *testing.T) {
	const pkg = "osixia-atoll-vm-net"
	root := t.TempDir()
	dest := filepath.Join(root, "usr/share/doc", pkg, "sbom.cdx.json")
	dir := filepath.Join(root, "usr/lib/osixia-atoll/vm/netvm")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("VERSIONS", "linux:amd64 1.0\nservice:all 2.0\n")
	write("vmlinuz", "abc")
	if err := os.Symlink("/missing", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	var first []byte
	for range 2 {
		if err := generate(root, pkg, "1.2.3"); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(dest)
		if err != nil {
			t.Fatal(err)
		}
		if first != nil && !bytes.Equal(first, data) {
			t.Fatal("inventory changes on second run")
		}
		first = data
	}
	var b sbom.Document
	if err := json.Unmarshal(first, &b); err != nil {
		t.Fatal(err)
	}
	if b.Format != "CycloneDX" || b.Metadata.Component.Name != pkg || b.Metadata.Component.Version != "1.2.3" || len(b.Components) != 4 {
		t.Fatalf("%+v", b)
	}
	file := b.Components[1]
	if file.Name != "usr/lib/osixia-atoll/vm/netvm/vmlinuz" || len(file.Hashes) != 1 || file.Hashes[0].Content != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("%+v", file)
	}
	if b.Components[2].Name != "linux" || b.Components[3].Version != "2.0" {
		t.Fatalf("%+v", b.Components)
	}
	listing := "installed\t" + pkg + "\t1.2.3\tamd64\tosixia-atoll\t1.2.3\n"
	system, err := sbom.System(root, "2026.1", listing, false)
	if err != nil {
		t.Fatal(err)
	}
	var merged sbom.Document
	if err := json.Unmarshal(system, &merged); err != nil || len(merged.Components) != 5 ||
		merged.Components[2].Hashes[0] != file.Hashes[0] || merged.Components[3].Name != "linux" {
		t.Fatalf("package did not survive aggregation: %v %+v", err, merged)
	}
	for _, bad := range []string{"linux\n", "linux 1\n", "osixia-atoll 1\n", "linux:amd64 1\nlinux:amd64 2\n"} {
		write("VERSIONS", bad)
		if err := generate(root, pkg, "1.2.3"); err == nil {
			t.Fatalf("accepted invalid VM inventory %q", bad)
		}
	}
}

func TestFrontendInventoryMatchesProgram(t *testing.T) {
	dir := t.TempDir()
	licenses := filepath.Join(dir, "dist/licenses")
	if err := os.MkdirAll(licenses, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) {
		if err := os.WriteFile(name, []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	const versions = "library 1.0\nlibrary 2.0\nlibrary 1.0\n"
	binary := filepath.Join(dir, "program")
	write(filepath.Join(licenses, "npm.txt"), versions)
	write(filepath.Join(licenses, "npm-licenses.txt"), "Notice")
	i := inventory{libraries: make(map[[3]string]bool)}
	write(binary, versions)
	if err := i.frontend(binary, dir, dir); err == nil {
		t.Fatal("accepted missing notices")
	}
	write(binary, versions+"Notice")
	if err := i.frontend(binary, dir, dir); err != nil {
		t.Fatal(err)
	}
	if len(i.libraries) != 2 {
		t.Fatal(i.libraries)
	}
}
