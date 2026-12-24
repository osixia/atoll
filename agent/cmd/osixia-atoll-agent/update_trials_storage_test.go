package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/contracts/isletfile"
)

// Keep real reference files, so that the manual cleanup checks their
// inodes and allocated blocks, as it does on a shared store.
func updateTrialImage(t *testing.T, s *islets, name, parent string) string {
	t.Helper()
	raw, disk, print := imageFile(t, strings.Repeat(name, 4096), func(m map[string]any) {
		if parent != "" {
			m["from"] = map[string]any{"name": "Base", "version": "1", "sha256": parent, "capacity": 1073741824}
		}
	})
	putImage(t, s.images, raw, print, false)
	if err := os.Chmod(disk, 0444); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(disk, filepath.Join(s.images, print, "reference.qcow2")); err != nil {
		t.Fatal(err)
	}
	return print
}

func updateTrialInstance(t *testing.T, s *islets, person, image, parent string) string {
	t.Helper()
	e, err := s.trusted.Add(envlist.Identity{Person: person, Publisher: "osixia", Islet: "internet", Version: "1", Image: image, Parent: parent}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return e.ID
}

// A prepared version can appear after the administrator saw the space
// estimate. After restart the unfinished switch must still protect its
// base, and stale confirmation must remove nothing, even unrelated files.
func TestUpdateTrialsCleanupDuringInterruptedSwitch(t *testing.T) {
	s, _, _ := testIslets(t, true)
	s.images = t.TempDir()
	s.initialImages = func(use func(map[string]bool)) { use(map[string]bool{}) }
	path := filepath.Join(t.TempDir(), "updates.json")
	s.updates = &isletUpdates{state: isletupdate.OpenState(path)}
	old := updateTrialImage(t, s, "old", "")
	base := updateTrialImage(t, s, "base", "")
	next := updateTrialImage(t, s, "new", base)
	spare := updateTrialImage(t, s, "unrelated", "")
	id := updateTrialInstance(t, s, "p1", old, "")
	before, err := s.cleanupImages(t.Context(), false, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.updates.state.Prepare(id, isletupdate.Prepared{From: "1", Version: "2", Image: next, Parent: base}); err != nil {
		t.Fatal(err)
	}
	if err = s.updates.state.Begin(id); err != nil {
		t.Fatal(err)
	}
	s.updates.state = isletupdate.OpenState(path)
	if _, err = s.cleanupImages(t.Context(), true, before.Token); !errors.Is(err, errCleanupChanged) {
		t.Fatalf("obsolete confirmation: %v", err)
	}
	if !isletimages.Has(s.images, spare) {
		t.Fatal("partial cleanup on stale confirmation")
	}
	after, err := s.cleanupImages(t.Context(), false, "")
	if err != nil {
		t.Fatal(err)
	}
	if after.DiskBytes >= before.DiskBytes || after.DiskBytes == 0 {
		t.Fatal("wrong revised estimate", before, after)
	}
	if _, err = s.cleanupImages(t.Context(), true, after.Token); err != nil {
		t.Fatal(err)
	}
	if isletimages.Has(s.images, spare) || !isletimages.Has(s.images, old) || !isletimages.Has(s.images, next) || !isletimages.Has(s.images, base) {
		t.Fatal("the unfinished switch lost an image or kept an unused one")
	}
}

// A second person's layer can be in a closed vault. The shared store
// sees only the registered parent, and must retain its ancestors too.
func TestUpdateTrialsSharedAncestorAcrossPeople(t *testing.T) {
	s, _, _ := testIslets(t, true)
	s.images = t.TempDir()
	root := updateTrialImage(t, s, "root", "")
	parent := updateTrialImage(t, s, "base", root)
	shared := updateTrialImage(t, s, "shared", parent)
	replacement := updateTrialImage(t, s, "next", "")
	first := updateTrialInstance(t, s, "p1", shared, parent)
	second := updateTrialInstance(t, s, "p2", strings.Repeat("a", 64), parent)
	if err := s.trusted.Updated(first, "2", false, false, isletfile.Limits{}, replacement, ""); err != nil {
		t.Fatal(err)
	}
	s.releaseImages(shared, parent)
	if isletimages.Has(s.images, shared) || !isletimages.Has(s.images, parent) || !isletimages.Has(s.images, root) {
		t.Fatal("cross-account dependencies not respected")
	}
	if err := s.trusted.Renewed(second, "2", false, false, isletfile.Limits{}, replacement, "", false, 1); err != nil {
		t.Fatal(err)
	}
	s.releaseImages(parent)
	if isletimages.Has(s.images, parent) || isletimages.Has(s.images, root) || !isletimages.Has(s.images, replacement) {
		t.Fatal("unused chain retained after the last renewal")
	}
}

// A return with no reply can make the old release request arrive again.
// Both versions share one base. Only the version just left may go.
func TestUpdateTrialsReleaseAfterReturn(t *testing.T) {
	s, _, _ := testIslets(t, true)
	s.images = t.TempDir()
	base := updateTrialImage(t, s, "base", "")
	old := updateTrialImage(t, s, "old", base)
	current := updateTrialImage(t, s, "new", base)
	id := updateTrialInstance(t, s, "p1", old, base)
	if err := s.trusted.Renewed(id, "2", false, false, isletfile.Limits{}, current, base, true, 1); err != nil {
		t.Fatal(err)
	}
	s.releaseImages(old, base)
	if !isletimages.Has(s.images, old) {
		t.Fatal("removed the kept version")
	}
	if _, err := s.trusted.BeginRevert(id); err != nil {
		t.Fatal(err)
	}
	if err := s.trusted.Reverted(id); err != nil {
		t.Fatal(err)
	}
	s.releaseImages(current, base)
	s.releaseImages(old, base)
	if !isletimages.Has(s.images, old) || !isletimages.Has(s.images, base) || isletimages.Has(s.images, current) {
		t.Fatal("wrong version released after returning")
	}
}
