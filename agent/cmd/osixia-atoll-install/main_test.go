package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/policybundle"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
	"github.com/osixia/atoll/contracts/installmedia"
)

func TestESPMount(t *testing.T) {
	etc := t.TempDir()
	path := filepath.Join(etc, "fstab")
	const uuid = "11111111-1111-4111-8111-111111111111"
	const options = " /efi vfat umask=0077,nosuid,nodev,noexec,nofail 0 2\n"
	const entry = "/dev/disk/by-designator/esp" + options
	const other = "# /efi\ntmpfs /tmp tmpfs nodev 0 0\n"
	for _, invalid := range []string{other, entry + entry, "LABEL=ESP" + options} {
		if err := os.WriteFile(path, []byte(invalid), 0644); err != nil {
			t.Fatal(err)
		}
		if espMount(etc, uuid) == nil {
			t.Fatal("accepted unexpected mount table")
		}
	}
	if err := os.WriteFile(path, []byte(other+entry), 0644); err != nil {
		t.Fatal(err)
	}
	if espMount(etc, uuid+"\n") == nil {
		t.Fatal("accepted malformed UUID")
	}
	if err := espMount(etc, uuid); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != other+"/dev/disk/by-partuuid/"+uuid+options {
		t.Fatalf("unexpected fstab %q: %v", got, err)
	}
}

func TestHasFlag(t *testing.T) {
	if !hasFlag("roothash=ab osixia-atoll.install quiet\n", installFlag) {
		t.Fatal("flag not seen")
	}
	if hasFlag("osixia-atoll.install=0 x-osixia-atoll.install", installFlag) {
		t.Fatal("part of a word taken for the flag")
	}
}

// fakeDisk makes a disk in a fake /sys/block.
func fakeDisk(t *testing.T, sys, name string, bytes int64, removable int) {
	t.Helper()
	dir := filepath.Join(sys, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for f, v := range map[string]string{"diskseq": "1", "size": strconv.FormatInt(bytes/512, 10), "removable": strconv.Itoa(removable), "ro": "0"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestChooseDisk(t *testing.T) {
	sys := t.TempDir()
	fakeDisk(t, sys, "sda", 64<<30, 0) // the ISO's, never chosen
	fakeDisk(t, sys, "vda", 40<<30, 0)
	fakeDisk(t, sys, "sdb", 64<<30, 1) // removable
	usb := filepath.Join(t.TempDir(), "usb1")
	fakeDisk(t, usb, "sdc", 64<<30, 0)
	if err := os.Symlink(filepath.Join(usb, "sdc"), filepath.Join(sys, "sdc")); err != nil {
		t.Fatal(err)
	}
	fakeDisk(t, sys, "loop0", 64<<30, 0)
	fakeDisk(t, sys, "sr0", 64<<30, 0)
	choose := func(sys string) (string, error) {
		found, _, err := candidates(sys, "sda")
		if err != nil {
			return "", err
		}
		return automaticDisk(t.Context(), found, func(context.Context, string) error { return nil })
	}
	if got, err := choose(sys); err != nil || got != "vda" {
		t.Fatal(got, err)
	}
	fakeDisk(t, sys, "nvme0n1", 128<<30, 0)
	if _, err := choose(sys); err == nil || !strings.Contains(err.Error(), "several") {
		t.Fatal("two disks accepted:", err)
	}
	small := t.TempDir()
	fakeDisk(t, small, "vda", 10<<30, 0)
	if _, err := choose(small); err == nil || !strings.Contains(err.Error(), "too small") {
		t.Fatal("small disk accepted:", err)
	}
}

func installationArchive(t *testing.T) (installmedia.Manifest, string) {
	t.Helper()
	if _, err := exec.LookPath("ostree"); err != nil {
		t.Skip("ostree unavailable")
	}
	repo, tree := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(tree, "system"), []byte("system"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runCmd(t.Context(), "ostree", "init", "--repo="+repo, "--mode=archive"); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), "ostree", "commit", "--repo="+repo, "--branch=atoll", "--tree=dir="+tree, "--subject=test").Output()
	if err != nil {
		t.Fatal(err)
	}
	return installmedia.Manifest{Ref: "atoll", Commit: strings.TrimSpace(string(out))}, repo
}

func TestBeforeWrite(t *testing.T) {
	m, repo := installationArchive(t)
	sys := t.TempDir()
	fakeDisk(t, sys, "vda", 64<<30, 0)
	checkTPM := func() error { return nil }
	var export *exportSource
	check := func(sequence int64) error {
		return beforeWrite(t.Context(), m, repo, sys, "", "vda", sequence, false, export, &catalogSources{}, checkTPM)
	}
	if err := check(2); err == nil {
		t.Fatal("confirmation reused for another disk")
	}
	if err := check(1); err != nil {
		t.Fatal(err)
	}
	export = &exportSource{parts: []policybundle.Part{{Kind: policybundle.PartStream, Size: 64 << 30}}}
	var full *stopError
	if err := check(1); !errors.As(err, &full) || full.Written || full.Kind != installv1.StopKind_STOP_KIND_DISK {
		t.Fatalf("export folder larger than the disk: %v", err)
	}
	export = nil
	checkTPM = func() error { return errTPMInUse }
	if err := check(1); err != errTPMInUse {
		t.Fatalf("TPM not checked: %v", err)
	}
	checkTPM = func() error { return nil }
	objects, err := filepath.Glob(filepath.Join(repo, "objects", "*", "*.filez"))
	if err != nil || len(objects) != 1 {
		t.Fatalf("repository objects: %v, %v", objects, err)
	}
	if err := os.Remove(objects[0]); err != nil {
		t.Fatal(err)
	}
	if err := check(1); err == nil {
		t.Fatal("repository missing an object was accepted")
	}
}

func TestVerifyRepository(t *testing.T) {
	m, repo := installationArchive(t)
	if err := verifyRepository(t.Context(), m, repo); err != nil {
		t.Fatal(err)
	}
	t.Run("different commit", func(t *testing.T) {
		other := m
		other.Commit = strings.Repeat("0", 64)
		if err := verifyRepository(t.Context(), other, repo); err == nil {
			t.Fatal("accepted a ref different from the manifest")
		}
	})
	t.Run("partial commit", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(repo, "state", m.Commit+".commitpartial"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := verifyRepository(t.Context(), m, repo); err == nil {
			t.Fatal("accepted a partial commit")
		}
	})
	// fsck may mark a damaged commit as partial. Start each check with
	// a fresh archive so a previous failure cannot mask the next one.
	for _, ext := range []string{"commit", "dirtree", "dirmeta", "filez"} {
		for _, damage := range []string{"missing", "truncated"} {
			t.Run(damage+" "+ext, func(t *testing.T) {
				m, repo := installationArchive(t)
				objects, err := filepath.Glob(filepath.Join(repo, "objects", "*", "*."+ext))
				if err != nil || len(objects) != 1 {
					t.Fatalf("repository objects: %v, %v", objects, err)
				}
				if damage == "missing" {
					err = os.Remove(objects[0])
				} else {
					err = os.Truncate(objects[0], 0)
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := verifyRepository(t.Context(), m, repo); err == nil {
					t.Fatal("accepted damaged archive")
				}
			})
		}
	}
}

func TestBootFilesRejectsChangedUKI(t *testing.T) {
	esp := t.TempDir()
	source := filepath.Join(t.TempDir(), "source.efi")
	if err := os.WriteFile(source, []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	uki := installmedia.UKI{Name: "atoll.efi", SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("original")))}
	if err := bootFiles(esp, uki, source); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("changed UKI: %v", err)
	}
	if _, err := os.Stat(filepath.Join(esp, "EFI")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("EFI files published: %v", err)
	}
}

func TestEraseChecksAllPartitionsBeforeWriting(t *testing.T) {
	sys := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	for _, path := range []string{"testdisk/holders", "testdisk/testdisk1/holders", "testdisk/testdisk2"} {
		if err := os.MkdirAll(filepath.Join(sys, path), 0700); err != nil {
			t.Fatal(err)
		}
	}
	holders := filepath.Join(sys, "testdisk/testdisk2/holders")
	var pathErr *os.PathError
	if err := eraseDisk(t.Context(), sys, "testdisk"); !errors.As(err, &pathErr) || pathErr.Path != holders {
		t.Fatalf("missing inventory: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(holders, "busy"), 0700); err != nil {
		t.Fatal(err)
	}
	var stop *stopError
	if err := eraseDisk(t.Context(), sys, "testdisk"); !errors.As(err, &stop) || stop.Written {
		t.Fatalf("busy partition: %v", err)
	}
}

func TestRepartNodes(t *testing.T) {
	out := `[{"type":"esp","label":"ESP","uuid":"11111111-1111-4111-8111-111111111111","node":"/dev/vda1"},{"type":"root-x86-64","label":"osixia-atoll-root","uuid":"22222222-2222-4222-8222-222222222222","node":"/dev/vda2"},{"type":"linux-generic","label":"osixia-atoll-swap","uuid":"44444444-4444-4444-8444-444444444444","node":"/dev/vda4"},{"type":"linux-generic","label":"osixia-atoll-data","uuid":"33333333-3333-4333-8333-333333333333","node":"/dev/vda3"}]`
	n, err := repartNodes([]byte(out), "/dev/vda")
	if err != nil || n["esp"].Node != "/dev/vda1" || n[rootLabel].Node != "/dev/vda2" || n[dataLabel] != (part{"/dev/vda3", "33333333-3333-4333-8333-333333333333"}) || n[swapLabel].Node != "/dev/vda4" {
		t.Fatal(n, err)
	}
	for _, bad := range []string{"/dev/sda3", "/dev/vdaa3", "/dev/vda", "/dev/vda3/other", "/dev/vda2"} {
		if _, err := repartNodes([]byte(strings.Replace(out, "/dev/vda3", bad, 1)), "/dev/vda"); err == nil {
			t.Fatalf("invalid or duplicate partition accepted: %s", bad)
		}
	}
	for _, pair := range [][2]string{{dataLabel, rootLabel}, {n[dataLabel].UUID, n[rootLabel].UUID}} {
		if _, err := repartNodes([]byte(strings.Replace(out, pair[0], pair[1], 1)), "/dev/vda"); err == nil {
			t.Fatalf("duplicate %s accepted", pair[1])
		}
	}
	if _, err := repartNodes([]byte(strings.ReplaceAll(out, "/dev/vda", "/dev/testdisk0p")), "/dev/testdisk0"); err != nil {
		t.Fatal(err)
	}
	if _, err := repartNodes([]byte(`[{"type":"esp","label":"ESP","uuid":"11111111-1111-4111-8111-111111111111","node":"/dev/vda1"}]`), "/dev/vda"); err == nil {
		t.Fatal("missing partitions accepted")
	}
	if _, err := repartNodes([]byte(strings.Replace(out, "33333333-3333-4333-8333-333333333333", "3333\\nWhat=/x", 1)), "/dev/vda"); err == nil {
		t.Fatal("bad UUID accepted")
	}
}

// The swap, encrypted by a key drawn at each start, after the data volume
// in crypttab, never in place of it; as much as the memory, up to 32 GiB.
func TestSwapEncrypted(t *testing.T) {
	etc := t.TempDir()
	if err := dataMountEncrypted(etc, "33333333-3333-4333-8333-333333333333"); err != nil {
		t.Fatal(err)
	}
	if err := swapEncrypted(etc, "44444444-4444-4444-8444-444444444444"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(etc, "crypttab"))
	if err != nil || !strings.Contains(string(b), dataVolume+" /dev/disk/by-partuuid/33333333-3333-4333-8333-333333333333 "+dataKeyFile+" headless") ||
		!strings.Contains(string(b), "osixia-atoll-swap /dev/disk/by-partuuid/44444444-4444-4444-8444-444444444444 /dev/urandom swap,plain,") {
		t.Fatalf("crypttab: %q %v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(etc, "systemd/system/swap.target.wants", swapUnit)); err != nil || !strings.Contains(string(b), "What=/dev/mapper/osixia-atoll-swap\n") {
		t.Fatalf("swap unit: %q %v", b, err)
	}
	if err := swapEncrypted(t.TempDir(), "4444\nWhat=/x"); err == nil {
		t.Fatal("bad UUID accepted")
	}
	for seen, want := range map[int64]int64{7 << 30: 7 << 30, 7<<30 + 1: 8 << 30, 15662520 << 10: 15 << 30, 64 << 30: 32 << 30} {
		if got := swapFor(seen); got != want {
			t.Fatalf("swap for %d: %d, not %d", seen, got, want)
		}
	}
}

func TestDataMount(t *testing.T) {
	etc := t.TempDir()
	if err := dataMount(etc, "33333333-3333-4333-8333-333333333333"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(etc, "systemd/system", dataUnit))
	if err != nil || !strings.Contains(string(b), "What=/dev/disk/by-partuuid/33333333-3333-4333-8333-333333333333\nWhere=/var/lib/osixia-atoll\n") {
		t.Fatal(string(b), err)
	}
	if l, err := os.Readlink(filepath.Join(etc, "systemd/system/local-fs.target.wants", dataUnit)); err != nil || l != "../"+dataUnit {
		t.Fatal(l, err)
	}
}

func TestAutomaticDiskWithoutPlan(t *testing.T) {
	unreadable := errors.New("cannot read disk")
	for _, tc := range []struct {
		name    string
		disks   []string
		want    string
		refusal error
	}{
		{"none", nil, "", errNoDisk},
		{"only empty", []string{"vda"}, "vda", nil},
		{"only occupied", []string{"vdb"}, "", errNotEmpty},
		{"only unreadable", []string{"vdc"}, "", unreadable},
		{"empty first", []string{"vda", "vdb"}, "", errSeveralDisks},
		{"empty last", []string{"vdb", "vda"}, "", errSeveralDisks},
		{"both empty", []string{"vda", "vdd"}, "", errSeveralDisks},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checked := 0
			got, err := automaticDisk(t.Context(), tc.disks, func(_ context.Context, name string) error {
				checked++
				switch name {
				case "vdb":
					return errNotEmpty
				case "vdc":
					return unreadable
				}
				return nil
			})
			if got != tc.want || !errors.Is(err, tc.refusal) {
				t.Fatalf("got %q, %v; want %q, %v", got, err, tc.want, tc.refusal)
			}
			if len(tc.disks) == 1 && checked != 1 || len(tc.disks) != 1 && checked != 0 {
				t.Fatalf("%d checks for %d disks", checked, len(tc.disks))
			}
			if err != nil {
				var stop *stopError
				if !errors.As(err, &stop) || stop.Written || stop.Text == "" {
					t.Fatalf("expected a refusal before any write, got %v", err)
				}
			}
		})
	}
}

func TestSecondEligibleDiskAppearsBeforeWrite(t *testing.T) {
	sys := t.TempDir()
	fakeDisk(t, sys, "vda", 64<<30, 0)
	_, sequences, err := candidates(sys, "sda")
	if err != nil {
		t.Fatal(err)
	}
	if !sameTarget(sys, "sda", "vda", sequences["vda"], true) {
		t.Fatal("unique disk refused")
	}
	fakeDisk(t, sys, "vdb", 64<<30, 0)
	if sameTarget(sys, "sda", "vda", sequences["vda"], true) {
		t.Fatal("automatic installation with two eligible disks")
	}
	if !sameTarget(sys, "sda", "vda", sequences["vda"], false) {
		t.Fatal("explicit choice of the same disk refused")
	}
}
