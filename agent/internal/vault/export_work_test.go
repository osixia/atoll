package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

func TestExportWorkspaceForAnUnencryptedSpace(t *testing.T) {
	v, f := newFake(t)
	v.ExportWork = filepath.Join(filepath.Dir(v.Images), "workspace")
	v.ExportClear = filepath.Join(filepath.Dir(v.Images), "people")
	v.WorkMount = v.Mount
	w := who{uid: uint32(os.Getuid()), person: "alice"}
	dir := filepath.Join(v.ExportClear, strconv.Itoa(os.Getuid()), w.person)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if outcome, err := v.openExportWork(t.Context(), w, 128<<20); err != nil || outcome != vaultv1.Outcome_OUTCOME_DONE {
		t.Fatalf("clear space workspace: %v %v", outcome, err)
	}
	if !f.mounts[filepath.Join(v.ExportWork, w.person)] {
		t.Fatal("workspace not mounted")
	}
	if err := v.CloseStaleExports(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.mounts[filepath.Join(v.ExportWork, w.person)] {
		t.Fatal("orphaned workspace still mounted")
	}
}

func TestExportWorkspaceRequiresReadOnlySourceAndCleansUp(t *testing.T) {
	v, f := newFake(t)
	v.ExportWork = filepath.Join(filepath.Dir(v.Images), "workspace")
	v.WorkMount = v.Mount
	w := who{uid: testUID, person: "alice"}
	if outcome, err := v.openExportWork(t.Context(), w, 256<<20); err != nil || outcome != vaultv1.Outcome_OUTCOME_MISSING {
		t.Fatalf("workspace without source: %v %v", outcome, err)
	}
	source := ExportSpace(v.Images, w.person)
	if err := os.MkdirAll(source, 0700); err != nil {
		t.Fatal(err)
	}
	f.mounts[source], f.opened[exportMapper(w.person)] = true, true
	if outcome, err := v.openExportWork(t.Context(), w, 95<<30); err != nil || outcome != vaultv1.Outcome_OUTCOME_NO_ROOM {
		t.Fatalf("workspace passed the disk reserve: %v %v", outcome, err)
	}
	reply, err := v.Do(t.Context(), &vaultv1.Request{
		Uid: w.uid, Person: w.person, Operation: vaultv1.Operation_OPERATION_OPEN_EXPORT_WORK, WorkBytes: 256 << 20,
	})
	if err != nil || reply.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		t.Fatalf("workspace refused: %v %v", reply, err)
	}
	where := filepath.Join(v.ExportWork, w.person)
	image := v.exportWorkImage(w.person)
	info, err := os.Stat(image)
	if err != nil || info.Mode().Perm() != 0600 || info.Size() != 256<<20 {
		t.Fatalf("invalid workspace backing file: %v %v", info, err)
	}
	key := f.formats[image][secretSlot]
	if len(key) != 64 || !f.mounts[where] || !f.mounts[source] {
		t.Fatal("workspace was not opened separately with its own random key")
	}
	if err := v.CloseStaleExports(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.mounts[where] || f.mounts[source] || f.opened[exportWorkMapper(w.person)] || f.opened[exportMapper(w.person)] {
		t.Fatal("the interrupted export kept an opening")
	}
	if _, err := os.Stat(image); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("encrypted workspace not removed: %v", err)
	}
}

func TestCloseStaleWorkspaceWithoutItsSource(t *testing.T) {
	v, f := newFake(t)
	v.ExportWork = filepath.Join(filepath.Dir(v.Images), "workspace")
	if err := os.MkdirAll(v.Images, 0700); err != nil {
		t.Fatal(err)
	}
	path := v.exportWorkImage("alice")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	f.opened[exportWorkMapper("alice")] = true
	if err := v.CloseStaleExports(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.opened[exportWorkMapper("alice")] {
		t.Fatal("workspace mapping persisted without its source")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abandoned backing file remains: %v", err)
	}
}

func TestExportWorkspaceMountFailureLeavesSourceForCleanup(t *testing.T) {
	v, f := newFake(t)
	v.ExportWork = filepath.Join(filepath.Dir(v.Images), "workspace")
	failure := errors.New("mount failed")
	v.WorkMount = func(string, string) error { return failure }
	w := who{uid: testUID, person: "alice"}
	source := ExportSpace(v.Images, w.person)
	if err := os.MkdirAll(source, 0700); err != nil {
		t.Fatal(err)
	}
	f.mounts[source], f.opened[exportMapper(w.person)] = true, true
	if outcome, err := v.openExportWork(t.Context(), w, 256<<20); !errors.Is(err, failure) || outcome != vaultv1.Outcome_OUTCOME_FAILED {
		t.Fatalf("failed workspace mount: %v %v", outcome, err)
	}
	if f.opened[exportWorkMapper(w.person)] || !f.opened[exportMapper(w.person)] {
		t.Fatal("workspace failure left its key or closed its source")
	}
	if _, err := os.Stat(v.exportWorkImage(w.person)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed workspace left a backing file: %v", err)
	}
}
