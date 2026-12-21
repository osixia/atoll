package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/backups"
)

// A fresh process dies inside changeDisk. No deferred cleanup runs. Check
// the qcow2 contents as well as the generation of both firmware files on
// recovery. A process death does not simulate loss of the device cache.
func TestUpdateTrialsWorkerLoss(t *testing.T) {
	for _, tool := range []string{"qemu-img", "qemu-io"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " unavailable")
		}
	}
	for _, tc := range []struct {
		name, kind, cut string
		renew, keep     bool
	}{
		{"update-with-earlier-backup", "switch", "saved-disk.qcow2", false, false},
		{"renew-replaces-earlier-backup", "switch", "published-disk.qcow2", true, true},
		{"renew-discards-both-generations", "switch", "published", true, false},
		{"revert-before-tpm", "revert", "published-uefi-vars.fd", false, false},
		{"reset-invalidates-restore-points", "reset", "saved-tpm", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			worker := os.Getenv("ATOLL_TEST_CHANGE_DISK") == tc.name
			dir := "."
			if worker {
				trial := os.NewFile(3, "trial")
				defer trial.Close()
				if err := trial.Chdir(); err != nil {
					t.Fatal(err)
				}
			} else {
				dir = t.TempDir()
			}
			path := func(name string) string { return filepath.Join(dir, name) }
			run := func(tool string, args ...string) {
				t.Helper()
				if out, err := exec.CommandContext(t.Context(), tool, args...).CombinedOutput(); err != nil {
					t.Fatalf("%s %v: %v %s", tool, args, err, out)
				}
			}
			create := func(file, value string) {
				run("qemu-img", "create", "-f", "qcow2", file, "16M")
				run("qemu-io", "-f", "qcow2", "-c", "write -P "+value+" 0 64k", file)
			}
			r := &vaultv1.ManagedBackup{Disk: path("disk.qcow2"), Nvram: path("uefi-vars.fd"), Tpm: path("tpm")}
			change := diskChange{ID: strings.Repeat("a", 32), Kind: tc.kind, Renew: tc.renew, Keep: tc.keep}
			if worker {
				err := changeDisk(r, change, func(file string) error {
					create(file, "0x33")
					return nil
				}, func(stage string) error {
					if stage == tc.cut {
						return syscall.Kill(os.Getpid(), syscall.SIGKILL)
					}
					return nil
				})
				t.Fatalf("worker passed %s: %v", tc.cut, err)
			}
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			seed := func(prefix, value string) {
				check(os.MkdirAll(path(prefix+"tpm"), 0700))
				create(path(prefix+"disk.qcow2"), value)
				check(os.WriteFile(path(prefix+"uefi-vars.fd"), []byte("efi"+value), 0600))
				check(os.WriteFile(path(prefix+"tpm/tpm2-00.permall"), []byte("tpm"+value), 0600))
			}
			seed("previous/", "0x11")
			seed("", "0x22")
			store := backups.Store{Disk: r.Disk, NVRAM: r.Nvram, TPM: r.Tpm}
			if tc.kind == "reset" {
				_, err := store.Create(t.Context(), "Before reset")
				check(err)
			}
			exe, err := os.Executable()
			check(err)
			cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestUpdateTrialsWorkerLoss$/^"+tc.name+"$")
			root, err := os.Open(dir)
			check(err)
			defer root.Close()
			cmd.ExtraFiles = []*os.File{root}
			cmd.Env = append(os.Environ(), "ATOLL_TEST_CHANGE_DISK="+tc.name)
			out, err := cmd.CombinedOutput()
			if err == nil || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("expected worker loss: %v %s", err, out)
			}
			if tc.kind == "reset" {
				r.Action = "recover"
				resumed, err := resumeReset(r)
				check(err)
				if !resumed {
					t.Fatal("pre-boot recovery missed reset")
				}
				points, err := store.List()
				check(err)
				if len(points) != 0 {
					t.Fatal("old restore points survived reset")
				}
			} else {
				// No access to the producer on recovery.
				check(changeDisk(r, change, nil, nil))
			}
			disk := func(file, value string) {
				run("qemu-img", "check", file)
				run("qemu-io", "-r", "-f", "qcow2", "-c", "read -P "+value+" 0 64k", file)
			}
			generation := func(prefix, value string) {
				disk(path(prefix+"disk.qcow2"), value)
				for name, want := range map[string]string{"uefi-vars.fd": "efi" + value, "tpm/tpm2-00.permall": "tpm" + value} {
					b, err := os.ReadFile(path(prefix + name))
					check(err)
					if string(b) != want {
						t.Fatalf("%s%s belongs to a different generation", prefix, name)
					}
				}
			}
			absent := func(name string) {
				t.Helper()
				if _, err := os.Lstat(path(name)); !os.IsNotExist(err) {
					t.Fatalf("%s remains: %v", name, err)
				}
			}
			absent(diskChangeOld)
			absent(diskChangeNew)
			if tc.kind == "revert" {
				generation("", "0x11")
			} else {
				disk(r.Disk, "0x33")
				absent("uefi-vars.fd")
				absent("tpm")
			}
			switch {
			case tc.keep:
				generation("previous/", "0x22")
			case tc.renew || tc.kind == "revert":
				absent("previous")
			default:
				generation("previous/", "0x11")
			}
			// The reply to recovery was lost and the disk has since been used.
			run("qemu-io", "-f", "qcow2", "-c", "write -P 0x44 0 64k", r.Disk)
			check(changeDisk(r, change, nil, nil))
			disk(r.Disk, "0x44")
		})
	}
}
