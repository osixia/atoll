package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// Stop after every persistent phase or file move, then resume with a fresh
// worker. Disk, boot variables and TPM must always end in one generation.
func TestVersionChangeInterrupted(t *testing.T) {
	phases := []string{"prepared", "saved-disk.qcow2", "saved-uefi-vars.fd", "saved-tpm", "saved", "published-disk.qcow2", "published-uefi-vars.fd", "published-tpm", "published", "done"}
	for _, kind := range []string{"switch", "revert"} {
		for _, stop := range phases {
			t.Run(kind+"/"+stop, func(t *testing.T) {
				dir := t.TempDir()
				r := &vaultv1.ManagedBackup{Disk: filepath.Join(dir, "disk.qcow2"), Nvram: filepath.Join(dir, "uefi-vars.fd"), Tpm: filepath.Join(dir, "tpm")}
				write := func(path, value string) {
					t.Helper()
					if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte(value), 0600); err != nil {
						t.Fatal(err)
					}
				}
				read := func(path string) string { b, _ := os.ReadFile(path); return string(b) }
				write(r.Disk, "current")
				write(r.Nvram, "current boot")
				write(filepath.Join(r.Tpm, "state"), "current tpm")
				if kind == "revert" {
					write(filepath.Join(dir, "previous", "disk.qcow2"), "former")
					write(filepath.Join(dir, "previous", "uefi-vars.fd"), "former boot")
					write(filepath.Join(dir, "previous", "tpm", "state"), "former tpm")
				}
				change := diskChange{ID: "11111111111111111111111111111111", Kind: kind, Renew: kind == "switch", Keep: kind == "switch"}
				creates := 0
				create := func(path string) error { creates++; return os.WriteFile(path, []byte("new"), 0600) }
				fault := errors.New("simulated interrupted worker")
				stopped := false
				err := changeDisk(r, change, create, func(phase string) error {
					if phase == stop {
						stopped = true
						return fault
					}
					return nil
				})
				if !errors.Is(err, fault) || !stopped {
					t.Fatalf("interruption not reached: %v", err)
				}
				if err := changeDisk(r, change, create, nil); err != nil {
					t.Fatal(err)
				}
				if kind == "switch" {
					if read(r.Disk) != "new" || read(filepath.Join(dir, "previous", "disk.qcow2")) != "current" || read(filepath.Join(dir, "previous", "tpm", "state")) != "current tpm" {
						t.Fatal("wrong generation after switch")
					}
					if _, err := os.Stat(r.Nvram); !os.IsNotExist(err) {
						t.Fatal("old boot variables remain on new disk")
					}
					if _, err := os.Stat(r.Tpm); !os.IsNotExist(err) {
						t.Fatal("old TPM remains on new disk")
					}
					if creates != 1 {
						t.Fatal("retry rebuilt replacement disk")
					}
				} else if read(r.Disk) != "former" || read(r.Nvram) != "former boot" || read(filepath.Join(r.Tpm, "state")) != "former tpm" {
					t.Fatal("wrong generation after revert")
				}
				write(r.Disk, "personal work after completion")
				if err := changeDisk(r, change, create, nil); err != nil {
					t.Fatal(err)
				}
				if read(r.Disk) != "personal work after completion" {
					t.Fatal("lost acknowledgement reset personal work")
				}
			})
		}
	}
}
