package main

import (
	"os"
	"path/filepath"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// A renewal keeps the former disk, boot variables and TPM aside, the next
// one replaces them; going back puts them in place again.
func TestKeepAndRevertPrevious(t *testing.T) {
	dir := t.TempDir()
	r := &vaultv1.ManagedBackup{Disk: filepath.Join(dir, "disk.qcow2"), Nvram: filepath.Join(dir, "uefi-vars.fd"), Tpm: filepath.Join(dir, "tpm")}
	write := func(p, s string) { os.WriteFile(p, []byte(s), 0o600) }
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	write(r.Disk, "worked")
	write(r.Nvram, "vars")
	os.Mkdir(r.Tpm, 0o700)
	write(filepath.Join(r.Tpm, "state"), "tpm")
	switchID := diskChange{ID: "11111111111111111111111111111111", Kind: "switch", Renew: true, Keep: true}
	if err := changeDisk(r, switchID, func(path string) error { return os.WriteFile(path, []byte("new"), 0600) }, nil); err != nil {
		t.Fatal(err)
	}
	if read(filepath.Join(dir, "previous", "disk.qcow2")) != "worked" || read(filepath.Join(dir, "previous", "tpm", "state")) != "tpm" {
		t.Fatal("not kept")
	}
	// The new version, then going back.
	write(r.Disk, "new")
	write(r.Nvram, "new vars")
	revertID := diskChange{ID: "22222222222222222222222222222222", Kind: "revert"}
	if err := changeDisk(r, revertID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if read(r.Disk) != "worked" || read(r.Nvram) != "vars" || read(filepath.Join(r.Tpm, "state")) != "tpm" {
		t.Fatal("not put back")
	}
	if _, err := os.Stat(filepath.Join(dir, "previous")); !os.IsNotExist(err) {
		t.Fatal("previous left")
	}
	if err := changeDisk(r, diskChange{ID: "33333333333333333333333333333333", Kind: "revert"}, nil, nil); err == nil {
		t.Fatal("went back to nothing")
	}
}
