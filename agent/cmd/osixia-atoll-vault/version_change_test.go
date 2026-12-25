package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/backups"
)

// Stop after every persistent phase or file move, then resume with a fresh
// worker. Disk, boot variables and TPM must always end in one generation.
func TestVersionChangeInterrupted(t *testing.T) {
	phases := []string{"prepared", "saved-disk.qcow2", "saved-uefi-vars.fd", "saved-tpm", "saved", "published-disk.qcow2", "published-uefi-vars.fd", "published-tpm", "published", "done"}
	for _, kind := range []string{"switch", "revert", "reset"} {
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
				if kind == "reset" && stop != "done" {
					r.Action = "restore"
					if _, err := resumeReset(r); err == nil {
						t.Fatal("restore allowed during reset")
					}
					r.Action = "recover"
					if resumed, err := resumeReset(r); !resumed || err != nil {
						t.Fatalf("resume: %v %v", resumed, err)
					}
				}
				if err := changeDisk(r, change, create, nil); err != nil {
					t.Fatal(err)
				}
				if kind == "switch" || kind == "reset" {
					if read(r.Disk) != "new" || kind == "switch" && (read(filepath.Join(dir, "previous", "disk.qcow2")) != "current" || read(filepath.Join(dir, "previous", "tpm", "state")) != "current tpm") {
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

func TestResetDiskInvalidatesPointsAndFirmware(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	run := func(name string, args ...string) {
		t.Helper()
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(name + " unavailable")
		}
		if out, err := exec.CommandContext(ctx, name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
	base := filepath.Join(dir, "base.qcow2")
	r := &vaultv1.ManagedBackup{Disk: filepath.Join(dir, "disk.qcow2"), Nvram: filepath.Join(dir, "uefi-vars.fd"), Tpm: filepath.Join(dir, "tpm")}
	run("qemu-img", "create", "-f", "qcow2", base, "16M")
	run("qemu-io", "-f", "qcow2", "-c", "write -P 0x11 0 64k", base)
	run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", base, r.Disk)
	run("qemu-io", "-f", "qcow2", "-c", "write -P 0x22 0 64k", r.Disk)
	if err := os.Mkdir(r.Tpm, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{r.Nvram, filepath.Join(r.Tpm, "tpm2-00.permall")} {
		if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := backups.Store{Disk: r.Disk, NVRAM: r.Nvram, TPM: r.Tpm}
	previous, err := s.Create(ctx, "Previous")
	if err != nil {
		t.Fatal(err)
	}
	// A kept version shares the store directory but has a distinct disk.
	switchVersion := diskChange{ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Kind: "switch", Renew: true, Keep: true}
	if err := changeDisk(r, switchVersion, func(next string) error {
		run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", base, next)
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	run("qemu-io", "-f", "qcow2", "-c", "write -P 0x33 0 64k", r.Disk)
	if err := os.Mkdir(r.Tpm, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{r.Nvram, filepath.Join(r.Tpm, "tpm2-00.permall")} {
		if err := os.WriteFile(path, []byte("current"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	point, err := s.Create(ctx, "Initial")
	if err != nil {
		t.Fatal(err)
	}
	if err := resetDisk(ctx, r, base); err != nil {
		t.Fatal(err)
	}
	run("qemu-io", "-r", "-f", "qcow2", "-c", "read -P 0x11 0 64k", r.Disk)
	for _, path := range []string{r.Nvram, r.Tpm, filepath.Join(dir, diskChangeOld), filepath.Join(dir, ".osixia-atoll-backups", "disk.qcow2", point.ID)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("old state remains: %s (%v)", path, err)
		}
	}
	if points, err := s.List(); err != nil || len(points) != 0 {
		t.Fatalf("points after reset: %v %v", points, err)
	}
	if err := s.Restore(ctx, point.ID); err == nil {
		t.Fatal("restored old generation")
	}
	revert := diskChange{ID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Kind: "revert"}
	if err := changeDisk(r, revert, nil, nil); err != nil {
		t.Fatal(err)
	}
	if points, err := s.List(); err != nil || len(points) != 1 || points[0].ID != previous.ID {
		t.Fatalf("previous version lost its points: %v %v", points, err)
	}
}

// A disk damaged, or whose header names another file, is reset over its
// reference alone, with a restoration cut before: nothing of it is read nor
// finished on the new disk.
func TestResetDamagedDisk(t *testing.T) {
	ctx := t.Context()
	run := func(name string, args ...string) {
		t.Helper()
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(name + " unavailable")
		}
		if out, err := exec.CommandContext(ctx, name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
	for name, damage := range map[string]func(dir, disk string){
		"another parent": func(dir, disk string) {
			run("qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "raw", "-b", "/etc/shadow", disk)
		},
		"not a disk": func(_, disk string) {
			if err := os.WriteFile(disk, []byte("torn"), 0600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			base := filepath.Join(dir, "base.qcow2")
			r := &vaultv1.ManagedBackup{Disk: filepath.Join(dir, "disk.qcow2"), Nvram: filepath.Join(dir, "uefi-vars.fd")}
			run("qemu-img", "create", "-f", "qcow2", base, "16M")
			run("qemu-io", "-f", "qcow2", "-c", "write -P 0x11 0 64k", base)
			run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", base, r.Disk)
			if err := os.WriteFile(r.Nvram, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			s := backups.Store{Disk: r.Disk, NVRAM: r.Nvram}
			point, err := s.Create(ctx, "Initial")
			if err != nil {
				t.Fatal(err)
			}
			journal := filepath.Join(dir, ".osixia-atoll-backups", "disk.qcow2", "restore.json")
			if err := os.WriteFile(journal, []byte(`{"id":"`+point.ID+`"}`), 0600); err != nil {
				t.Fatal(err)
			}
			damage(dir, r.Disk)
			if err := resetDisk(ctx, r, base); err != nil {
				t.Fatal(err)
			}
			run("qemu-io", "-r", "-f", "qcow2", "-c", "read -P 0x11 0 64k", r.Disk)
			if pending, err := s.Pending(); err != nil || pending {
				t.Fatal("a restoration left to finish on the new disk", err)
			}
			if points, err := s.List(); err != nil || len(points) != 0 {
				t.Fatal(points, err)
			}
			if err := s.Recover(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
