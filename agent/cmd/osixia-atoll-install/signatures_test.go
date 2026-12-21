package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Exercise the actual probes without ever supplying a block device.
func TestAutomaticDiskSignatures(t *testing.T) {
	for _, tool := range []string{"blkid", "wipefs", "mkfs.ext4"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "disk")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 8<<20); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, path string, empty, occupied bool) {
		t.Helper()
		got, err := automaticDisk(t.Context(), []string{"vda"}, func(ctx context.Context, _ string) error {
			return checkSignatures(ctx, path)
		})
		if empty {
			if got != "vda" || err != nil {
				t.Fatalf("blank disk: %q, %v", got, err)
			}
			return
		}
		var stop *stopError
		if got != "" || !errors.As(err, &stop) || stop.Written || errors.Is(err, errNotEmpty) != occupied {
			t.Fatalf("expected refusal before writing: %q, %v", got, err)
		}
	}
	t.Run("blank", func(t *testing.T) { check(t, path, true, false) })
	if out, err := exec.Command("mkfs.ext4", "-F", "-q", path).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("ext4", func(t *testing.T) { check(t, path, false, true) })
	t.Run("missing", func(t *testing.T) { check(t, path+".missing", false, false) })
	t.Run("permission denied", func(t *testing.T) {
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Chmod(path, 0600); err != nil {
				t.Error(err)
			}
		})
		if f, err := os.Open(path); err == nil {
			f.Close()
			t.Skip("account can read mode 000")
		}
		check(t, path, false, false)
	})
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("disk changed during probe: %v", err)
	}
}
