package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgfile"
)

// Asked where the disk stays in clear, the installation goes on without;
// not asked, nothing changes. The window says it only when asked and absent.
func TestAuthenticate(t *testing.T) {
	for _, c := range []struct{ asked, strong, want bool }{{false, false, false}, {false, true, false}, {true, true, true}, {true, false, false}} {
		if got := authenticate(c.asked, c.strong, "no TPM 2.0"); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
		org := &candidate{File: &orgfile.File{Organization: &enrollmentv1.Organization{AuthenticatedDisk: c.asked}}}
		if missing, want := authenticatedDiskMissing(org, c.strong), c.asked && !c.strong; missing != want {
			t.Errorf("%+v: said missing %v", c, missing)
		}
	}
}

// What osixia-atoll-agent --check-disks expects: dropping an option would
// make volumes it refuses at the first start. No key in an argument.
func TestAuthenticatedFormat(t *testing.T) {
	for _, want := range []string{"--cipher=aes-xts-plain64", "--key-size=512", "--integrity=hmac-sha256", "--sector-size=4096"} {
		if !slices.Contains(authenticatedFormat, want) {
			t.Error("format without", want)
		}
	}
	for _, refused := range authenticatedFormat {
		if strings.Contains(refused, "no-journal") || strings.Contains(refused, "no-wipe") {
			t.Error("format with", refused)
		}
	}
}

// The output of cryptsetup 2.8, and lines it does not write.
func TestReadWipe(t *testing.T) {
	var got []int64
	readWipe(strings.NewReader(`{"device":"/dev/vda1","device_bytes":"444596224","device_size":"1040322560","speed":"444505544","eta_ms":"1340","time_ms":"1000"}
not json
{"device_bytes":"-1"}
{"device_bytes":"1040322560"}
`+strings.Repeat("x", 100<<10)), func(n int64) { got = append(got, n) })
	if !slices.Equal(got, []int64{444596224, 1040322560}) {
		t.Fatal(got)
	}
}

func TestPace(t *testing.T) {
	now := time.Unix(1000, 0)
	var percent int
	var minutes uint32
	p := newPace(1000, func() time.Time { return now }, func(a int, b uint32) { percent, minutes = a, b })
	now = now.Add(5 * time.Second)
	if p.at(50); percent != 5 || minutes != 0 {
		t.Fatal("told too early", percent, minutes)
	}
	now = now.Add(55 * time.Second)
	if p.at(100); percent != 10 || minutes != 10 {
		t.Fatal("after a minute", percent, minutes)
	}
	if p.done(200); percent != 20 || minutes != 5 {
		t.Fatal("root done", percent, minutes)
	}
	if p.at(800); percent != 100 || minutes != 1 {
		t.Fatal("at the end", percent, minutes)
	}
	if p.at(5000); percent != 100 {
		t.Fatal("past the end", percent)
	}
}

func TestProtectProgress(t *testing.T) {
	w := newWindow()
	w.protectProgress(34, 23)
	if s, _ := w.snapshot(); s.ProtectPercent == nil || *s.ProtectPercent != 34 || s.ProtectMinutes != 23 {
		t.Fatal(s)
	}
	w.protectProgress(-1, 0)
	if s, _ := w.snapshot(); s.ProtectPercent != nil || s.ProtectMinutes != 0 {
		t.Fatal(s)
	}
}

// The mount of data waits for the check of the disks, and nothing of it
// on a computer without an authenticated disk.
func TestDataMountAuthenticated(t *testing.T) {
	const uuid = "0a0a0a0a-0000-4000-8000-000000000001"
	read := func(write func(string, string) error) string {
		etc := t.TempDir()
		if err := write(etc, uuid); err != nil {
			t.Fatal(err)
		}
		if target, err := os.Readlink(filepath.Join(etc, "systemd/system/local-fs.target.wants", dataUnit)); err != nil || target != "../"+dataUnit {
			t.Fatal(target, err)
		}
		if b, err := os.ReadFile(filepath.Join(etc, "crypttab")); err != nil || !strings.Contains(string(b), uuid) {
			t.Fatal(string(b), err)
		}
		b, err := os.ReadFile(filepath.Join(etc, "systemd/system", dataUnit))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	unit := read(dataMountAuthenticated)
	for _, want := range []string{"\nRequires=osixia-atoll-check-disks.service\n", "\nAfter=osixia-atoll-check-disks.service\n", "\nWhat=/dev/mapper/osixia-atoll-data\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("without %q: %s", want, unit)
		}
	}
	if strings.Index(unit, "Requires=") > strings.Index(unit, "[Mount]") {
		t.Error("requirement outside [Unit]")
	}
	if unit := read(dataMountEncrypted); strings.Contains(unit, "check-disks") {
		t.Errorf("checked without being asked: %s", unit)
	}
}

// Only an installation cut before its end is begun again without a
// question: never an installed disk, one with another partition, nor one
// whose root no longer reads.
func TestUnfinished(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	label := func(out string, status string) {
		if err := os.WriteFile(filepath.Join(bin, "blkid"), []byte("#!/bin/sh\necho '"+out+"'\nexit "+status+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	disk := func(names ...string) string {
		dir := t.TempDir()
		for i, name := range names {
			part := filepath.Join(dir, "sda", "sda"+string(rune('1'+i)))
			if err := os.MkdirAll(part, 0o755); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(part, "uevent"), []byte("DEVTYPE=partition\nPARTNAME="+name+"\n"), 0o644)
		}
		return dir
	}
	ours := []string{"esp", rootLabel, swapLabel, dataLabel}
	const cut = "TYPE=crypto_LUKS\nVERSION=2\nLABEL=osixia-atoll-unfinished"
	for _, c := range []struct {
		name, out, status string
		parts             []string
		want              bool
	}{
		{"cut", cut, "0", ours, true},
		{"installed", "TYPE=crypto_LUKS\nVERSION=2\nLABEL=osixia-atoll-root", "0", ours, false},
		{"without a label", "TYPE=crypto_LUKS\nVERSION=2", "0", ours, false},
		{"root unreadable", "", "2", ours, false},
		{"another format of that label", "TYPE=ext4\nLABEL=osixia-atoll-unfinished", "0", ours, false},
		{"a longer label", cut + "-x", "0", ours, false},
		{"another partition", cut, "0", append(slices.Clone(ours), "photos"), false},
		{"other partitions", cut, "0", []string{"esp", "photos", swapLabel, dataLabel}, false},
		{"empty", cut, "0", nil, false},
	} {
		label(c.out, c.status)
		if got := unfinished(context.Background(), disk(c.parts...), "sda"); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
