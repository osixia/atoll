package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDiskUsed: a disk the computer uses, by a partition mounted, as swap
// or under another device, is never read for its files.
func TestDiskUsed(t *testing.T) {
	root := t.TempDir()
	block := filepath.Join(root, "block")
	write := func(name, content string) {
		p := filepath.Join(block, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("sda/dev", "8:0\n")
	write("sda/sda1/dev", "8:1\n")
	write("sdb/dev", "8:16\n")
	write("sdb/sdb1/dev", "8:17\n")
	write("sdc/dev", "8:32\n")
	write("sdd/dev", "8:48\n")
	write("sdd/sdd1/dev", "8:49\n")
	if err := os.MkdirAll(filepath.Join(block, "sdd", "sdd1", "holders", "dm-0"), 0o755); err != nil {
		t.Fatal(err)
	}
	mountinfo := filepath.Join(root, "mountinfo")
	swaps := filepath.Join(root, "swaps")
	if err := os.WriteFile(mountinfo, []byte("36 1 8:1 / / rw - ext4 /dev/sda1 rw\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(swaps, []byte("Filename Type Size Used Priority\n/dev/sdc partition 1 0 -2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, used := range map[string]bool{"sda": true, "sdb": false, "sdc": true, "sdd": true, "sde": true} {
		if got := diskUsed(block, mountinfo, swaps, name); got != used {
			t.Errorf("%s: used %v, want %v", name, got, used)
		}
	}
}
