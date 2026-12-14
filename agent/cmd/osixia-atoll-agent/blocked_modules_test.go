package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestWriteBlockedModules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "osixia-atoll-blocked.conf")
	if err := writeBlockedModules(path, []string{"usb-storage", "firewire_core"}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "# Osixia Atoll: kernel modules forbidden by the administrator of this computer.\n" +
		"# Written by osixia-atoll-agent from the configuration of the computer; changes here are lost.\n" +
		"blacklist usb-storage\ninstall usb-storage /bin/false\nblacklist firewire_core\ninstall firewire_core /bin/false\n"
	if string(got) != want {
		t.Fatalf("rules:\n%s", got)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", info.Mode())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("temporary file left: %v", entries)
	}
	// A name that could add a rule never reaches the file.
	if err := writeBlockedModules(path, []string{"usb\ninstall x /bin/sh"}); err == nil {
		t.Fatal("invalid name written")
	}
	if err := writeBlockedModules(path, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("empty list left the file")
	}
	if err := writeBlockedModules(path, nil); err != nil {
		t.Fatal(err)
	}
}

func TestWriteBlockedModulesRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "osixia-atoll-blocked.conf")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := writeBlockedModules(path, []string{"usb_storage"}); err == nil {
		t.Fatal("written through a link")
	}
	if err := writeBlockedModules(path, nil); err == nil {
		t.Fatal("removed a link")
	}
	linkedDir := filepath.Join(t.TempDir(), "modprobe.d")
	if err := os.Symlink(dir, linkedDir); err != nil {
		t.Fatal(err)
	}
	if err := writeBlockedModules(filepath.Join(linkedDir, "x.conf"), []string{"usb_storage"}); err == nil {
		t.Fatal("written in a linked directory")
	}
	if b, _ := os.ReadFile(target); string(b) != "kept" {
		t.Fatal("target changed")
	}
}

func TestBlockedModulesState(t *testing.T) {
	proc := []byte("usb_storage 81920 0 - Live 0x0000000000000000\nkvm_intel 401408 0 - Live 0x0000000000000000\n")
	builtin := []byte("kernel/drivers/usb/core/usbcore.ko\nkernel/drivers/firewire/firewire-core.ko\n")
	loaded, inside := blockedModulesState([]string{"usb-storage", "firewire_core", "bluetooth"}, proc, builtin)
	if !slices.Equal(loaded, []string{"usb-storage"}) || !slices.Equal(inside, []string{"firewire_core"}) {
		t.Fatalf("loaded %v, built in %v", loaded, inside)
	}
}
