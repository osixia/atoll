package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPreparePortsRepeatedAndRepair(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ports")
	for range 3 {
		if err := prepareFilesPorts(dir, os.Geteuid()); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := prepareFilesPorts(dir, os.Geteuid()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("mode %v: %v", info, err)
	}
}
func TestPreparePortsRejectsLinkAndFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := prepareFilesPorts(link, os.Geteuid()); err == nil {
		t.Fatal("followed directory link")
	}
	info, _ := os.Stat(target)
	if info.Mode().Perm() != 0755 {
		t.Fatal("changed link target")
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareFilesPorts(file, os.Geteuid()); err == nil {
		t.Fatal("accepted regular file")
	}
}

// Run this integration case as root in the service's actual capability
// sandbox with systemd-run. The ordinary unit suite safely skips it.
func TestPreparePortsRestrictedRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires restricted root (systemd-run)")
	}
	const sessionUID = 65534
	dir := filepath.Join(t.TempDir(), "ports")
	// Creation and repeat on an already delegated directory must both work.
	for range 3 {
		if err := prepareFilesPorts(dir, sessionUID); err != nil {
			t.Fatal(err)
		}
	}
	// Reclaim ownership to simulate a legacy directory with unsafe mode.
	if err := os.Chown(dir, 0, -1); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, sessionUID, -1); err != nil {
		t.Fatal(err)
	}
	if err := prepareFilesPorts(dir, sessionUID); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("unsafe repaired directory: %v %v", info, err)
	}
}
