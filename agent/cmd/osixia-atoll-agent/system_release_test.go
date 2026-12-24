package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReleaseBootEntries(t *testing.T) {
	p := slotPlan{Active: "b", Current: systemDeployment{Version: "2"}, Other: &systemDeployment{Version: "1"}, Linked: true}
	const current = "osixia-atoll-2-b.efi"
	const old = "osixia-atoll-1-a.efi"
	for _, tc := range []struct {
		status  string
		entries []string
		want    string
		reject  bool
	}{
		{"clean", []string{current, old}, old, false},
		{"good", []string{current, "osixia-atoll-1-a.pending"}, "osixia-atoll-1-a.pending", false},
		{"good", []string{current, "osixia-atoll-1-a+1.efi"}, "osixia-atoll-1-a+1.efi", false},
		{"good", []string{current, "osixia-atoll-1-a.pending", "osixia-atoll-1-a+1.efi"}, "", true},
		{"good", []string{current}, "", false},
		{"good", []string{current, "osixia-atoll-1-a+0-1.efi"}, "osixia-atoll-1-a+0-1.efi", false},
		{"good", []string{current, "osixia-atoll-1-a+0.efi"}, "osixia-atoll-1-a+0.efi", false},
		{"good", []string{current, "osixia-atoll-1-a+2.efi"}, "", true},
		{"dirty", []string{current, old}, "", true},
		{"indeterminate", []string{current, old}, "", true},
		{"bad", []string{current, old}, "", true},
		{"", []string{current, old}, "", true},
		{"clean", []string{old}, "", true},
		{"good", []string{old, "osixia-atoll-2-b+0-1.efi"}, "", true},
		{"good", []string{current, "osixia-atoll-1-b.efi"}, "", true},
		{"good", []string{current, "osixia-atoll-3-a.efi"}, "", true},
		{"good", []string{current, "other.efi", old}, "", true},
	} {
		dir := t.TempDir()
		for _, name := range tc.entries {
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		got, err := p.bootEntries(dir, tc.status)
		if (err != nil) != tc.reject || got != tc.want {
			t.Fatalf("%+v: %q, %v", tc, got, err)
		}
	}
}

// Without the path, the trial start of a version could neither prepare the
// next one nor go back: the block device of /efi is hidden from these units.
func TestBootStatusWithoutDevices(t *testing.T) {
	if !slices.Contains(bootStatus, "--path=/efi") {
		t.Fatalf("%v looks for the EFI partition by its device", bootStatus)
	}
	for _, unit := range []string{"release", "select"} {
		b, err := os.ReadFile("../../deploy/osixia-atoll-system-" + unit + ".service")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "\nAssertPathIsMountPoint=/efi\n") {
			t.Errorf("%s: /efi not required to be mounted", unit)
		}
	}
}
