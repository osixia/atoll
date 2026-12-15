package personaldir

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPauseKeepsSettingsAndRefusesAllAccess(t *testing.T) {
	d, err := Open(t.TempDir(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.Write("rules.pb", []byte("kept")); err != nil {
		t.Fatal(err)
	}
	next, err := Open(t.TempDir(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	d.SetPaused(true)
	d.SetPaused(true)
	if _, err := d.Read("rules.pb", 10); !errors.Is(err, ErrPaused) {
		t.Fatalf("read while paused: %v", err)
	}
	if err := d.Write("rules.pb", []byte("changed")); !errors.Is(err, ErrPaused) {
		t.Fatalf("write while paused: %v", err)
	}
	if err := d.CopyTo(next); !errors.Is(err, ErrPaused) {
		t.Fatalf("copy while paused: %v", err)
	}
	if _, err := d.OpenIsletStorage("islet-00000001", os.Getuid()+1, os.Getgid()+1); !errors.Is(err, ErrPaused) {
		t.Fatalf("storage publication while paused: %v", err)
	}
	d.SetPaused(false)
	if b, err := d.Read("rules.pb", 10); err != nil || string(b) != "kept" {
		t.Fatalf("resumed settings: %q, %v", b, err)
	}
	if err := d.CopyTo(next); err != nil {
		t.Fatal(err)
	}
	if b, err := next.Read("rules.pb", 10); err != nil || string(b) != "kept" {
		t.Fatalf("copy after resume: %q, %v", b, err)
	}
}

func TestPauseDoesNotProbeTheFilesystem(t *testing.T) {
	space := t.TempDir()
	d, err := Open(space, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetPaused(true)
	// The directory has disappeared; a paused read must still return the
	// gate error, without consulting the filesystem or using defaults.
	if err := os.Remove(filepath.Join(space, Name)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read("missing.pb", 10); !errors.Is(err, ErrPaused) {
		t.Fatalf("filesystem consulted while paused: %v", err)
	}
}
