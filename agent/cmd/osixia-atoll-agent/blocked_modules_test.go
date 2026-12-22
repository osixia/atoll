package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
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

func TestReadNeededModules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "osixia-atoll-iso.conf")
	if err := os.WriteFile(path, []byte("# Osixia Atoll\nkvm_intel\n\n  dm-crypt  \n; old style\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	needed, err := readNeededModules(path)
	if err != nil || len(needed) != 2 || !needed["kvm_intel"] || !needed["dm_crypt"] {
		t.Fatalf("needed = %v, %v", needed, err)
	}
	for _, bad := range []string{"kvm intel\n", "KVM\n", "kvm\x00\n"} {
		if err := os.WriteFile(path, []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readNeededModules(path); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if err := os.WriteFile(path, make([]byte, 64<<10+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readNeededModules(path); err == nil {
		t.Fatal("a list too long accepted")
	}
	if needed, err := readNeededModules(filepath.Join(dir, "absent.conf")); err != nil || len(needed) != 0 {
		t.Fatalf("absent list = %v, %v", needed, err)
	}
	link := filepath.Join(dir, "link.conf")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readNeededModules(link); err == nil {
		t.Fatal("a link followed")
	}
}

func TestRefuseNeededModules(t *testing.T) {
	defer func(f func() (map[string]bool, error)) { neededModules = f }(neededModules)
	neededModules = nil
	if err := refuseNeededModules([]string{"kvm_intel"}, nil); err != nil {
		t.Fatalf("out of our ISO: %v", err)
	}
	neededModules = func() (map[string]bool, error) { return map[string]bool{"kvm_intel": true, "dm_crypt": true}, nil }
	if err := refuseNeededModules([]string{"usb_storage", "kvm-intel"}, []string{"usb_storage"}); err == nil || err.Error() != "Osixia Atoll a besoin du module kvm-intel." {
		t.Fatalf("added needed module: %v", err)
	}
	// Already there (the MDM, or kept from before): not refused here, never
	// written by apply.
	if err := refuseNeededModules([]string{"dm_crypt", "usb_storage"}, []string{"dm-crypt"}); err != nil {
		t.Fatalf("kept: %v", err)
	}
	neededModules = func() (map[string]bool, error) { return nil, os.ErrNotExist }
	if err := refuseNeededModules([]string{"usb_storage"}, nil); err == nil {
		t.Fatal("added without the list")
	}
	if err := refuseNeededModules(nil, []string{"usb_storage"}); err != nil {
		t.Fatalf("removed without the list: %v", err)
	}
}

func TestBlockedModulesSkipsNeeded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "osixia-atoll-blocked.conf")
	needed := func() (map[string]bool, error) { return map[string]bool{"kvm_intel": true}, nil }
	b := &blockedModules{path: path, names: func() []string { return []string{"kvm-intel", "usb_storage"} }, needed: needed}
	b.apply()
	got, err := os.ReadFile(path)
	if err != nil || !slices.Equal(got, blockedModulesRules([]string{"usb_storage"})) {
		t.Fatalf("rules = %q, %v", got, err)
	}
	b.needed = func() (map[string]bool, error) { return nil, os.ErrNotExist }
	b.apply()
	if got, err := os.ReadFile(path); err != nil || !slices.Equal(got, blockedModulesRules([]string{"kvm-intel", "usb_storage"})) {
		t.Fatalf("without the list, rules = %q, %v", got, err)
	}
}

// The hardware cut forbids its drivers beside the modules named, a module
// Atoll needs left out whatever names it.
func TestBlockedModulesHardwareOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "osixia-atoll-blocked.conf")
	c := policy.Computer{
		BlockedModules: &policy.Setting[[]string]{Value: []string{"usb_storage"}},
		HardwareOff:    &policy.Setting[[]string]{Value: []string{policy.HardwareFireWire}},
	}
	needed := func() (map[string]bool, error) { return map[string]bool{"firewire_sbp2": true}, nil }
	b := &blockedModules{path: path, names: c.ForbiddenModules, needed: needed}
	b.apply()
	want := blockedModulesRules([]string{"usb_storage", "firewire_core", "firewire_ohci", "firewire_net", "nosy"})
	if got, err := os.ReadFile(path); err != nil || !slices.Equal(got, want) {
		t.Fatalf("rules = %q, %v", got, err)
	}
	defer func(f func() (map[string]bool, error)) { neededModules = f }(neededModules)
	neededModules = needed
	if err := refuseNeededModules(c.ForbiddenModules(), nil); err == nil || err.Error() != "Osixia Atoll a besoin du module firewire_sbp2." {
		t.Fatalf("hardware with a needed driver: %v", err)
	}
}
