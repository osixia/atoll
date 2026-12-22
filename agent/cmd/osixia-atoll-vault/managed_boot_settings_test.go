package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Only a template of the distribution is read, never a path of the islet.
func TestFirmwareTemplate(t *testing.T) {
	for path, want := range map[string]bool{
		"/usr/share/OVMF/OVMF_VARS_4M.ms.fd":   true,
		"/usr/share/AAVMF/AAVMF_VARS.ms.fd":    true,
		"/usr/share/OVMF/../../../etc/shadow":  false,
		"/var/lib/osixia-atoll/x/uefi-vars.fd": false,
		"/usr/share/OVMF/.hidden":              false,
	} {
		if got := firmwareTemplate.MatchString(path); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
}

// The variables of an islet are read from a regular file of its account,
// never through a link.
func TestReadStoreRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "uefi-vars.fd")
	if err := os.WriteFile(file, []byte("vars"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.fd")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if raw, err := readStore(file, os.Getuid()); err != nil || string(raw) != "vars" {
		t.Fatalf("%q %v", raw, err)
	}
	if _, err := readStore(link, os.Getuid()); err == nil {
		t.Fatal("link followed")
	}
	if _, err := readStore(file, os.Getuid()+1); err == nil {
		t.Fatal("file of another account read")
	}
	if _, err := readStore(dir, -1); err == nil {
		t.Fatal("directory read")
	}
}
