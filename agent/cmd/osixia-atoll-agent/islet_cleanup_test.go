package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
)

func TestManualImageCleanup(t *testing.T) {
	s, _, _ := testIslets(t, true)
	s.images = t.TempDir()
	s.updates = &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "updates.json"))}
	initial := map[string]bool{}
	s.initialImages = func(f func(map[string]bool)) { f(initial) }
	put := func(name, parent string) string {
		t.Helper()
		raw, disk, print := imageFile(t, name, func(m map[string]any) {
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
	base := put("base", "")
	old := put("old", base)
	current := put("current", "")
	next := put("next", "")
	policy := put("import", "")
	initial[policy] = true
	entry, err := s.trusted.Add(envlist.Identity{Publisher: "osixia", Islet: "internet", Person: "p2", Version: "1", Image: old, Parent: base}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.trusted.Renewed(entry.ID, "2", false, false, isletfile.Limits{}, current, "", true, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.updates.state.Prepare(entry.ID, isletupdate.Prepared{From: "2", Version: "3", Image: next}); err != nil {
		t.Fatal(err)
	}
	call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	preview := func() *agentv1.IsletCleanup {
		t.Helper()
		r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_PREVIEW_ISLET_CLEANUP})
		if r.Error != "" || r.IsletCleanup == nil {
			t.Fatalf("preview: %v", r)
		}
		return r.IsletCleanup
	}
	if preview().DiskBytes != 0 {
		t.Fatal("live, previous, prepared or policy image offered")
	}
	unused := put(strings.Repeat("x", 8192), "")
	first := preview()
	if first.DiskBytes == 0 || !isletimages.Has(s.images, unused) {
		t.Fatal("invalid preview")
	}
	layer := put("layer", unused)
	for _, token := range []string{"", first.Token} {
		if _, err := s.cleanupImages(t.Context(), true, token); !errors.Is(err, errCleanupChanged) || !isletimages.Has(s.images, unused) {
			t.Fatal("stale confirmation accepted")
		}
	}
	second := preview()
	initial[layer] = true
	if _, err := s.cleanupImages(t.Context(), true, second.Token); !errors.Is(err, errCleanupChanged) {
		t.Fatal("new dependency ignored")
	}
	delete(initial, layer)
	finish := s.beginImageImport()
	if _, err := s.cleanupImages(t.Context(), true, second.Token); !errors.Is(err, errCleanupBusy) {
		t.Fatal("cleanup during import")
	}
	finish()
	s.keeper.jobs = map[string]*keepJob{"copy": {}}
	if _, err := s.cleanupImages(t.Context(), true, second.Token); !errors.Is(err, errCleanupBusy) {
		t.Fatal("cleanup during copy")
	}
	s.keeper.jobs = nil
	r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_CLEAN_ISLET_IMAGES, IsletCleanupToken: second.Token})
	if r.Error != "" || r.GetIsletCleanup().GetDiskBytes() != second.DiskBytes || isletimages.Has(s.images, unused) || isletimages.Has(s.images, layer) {
		t.Fatalf("cleanup: %v", r)
	}
	for _, print := range []string{base, old, current, next, policy} {
		if !isletimages.Has(s.images, print) {
			t.Fatal("removed a dependency")
		}
	}
	put("spare", "")
	if _, err := s.trusted.Add(envlist.Identity{Person: "p3"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.cleanupImages(t.Context(), false, ""); !errors.Is(err, errCleanupBusy) {
		t.Fatal("unknown dependency ignored")
	}
}
