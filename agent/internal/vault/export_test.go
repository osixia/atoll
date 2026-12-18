package vault

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"golang.org/x/sys/unix"
)

func TestExportWaitsForPreviousVaultToClose(t *testing.T) {
	v, f := newFake(t)
	v.ExportMount = v.Mount
	ctx := t.Context()
	first, next := who{uid: testUID, person: "first"}, who{uid: testUID, person: "next"}
	if err := os.MkdirAll(v.Images, 0700); err != nil {
		t.Fatal(err)
	}
	for _, w := range []who{first, next} {
		if err := os.WriteFile(v.image(w.person), []byte("LUKS"), 0600); err != nil {
			t.Fatal(err)
		}
		f.formats[v.image(w.person)] = map[string]string{recoverySlot: "recovery"}
	}
	open := func(w who, want vaultv1.Outcome) {
		t.Helper()
		if got, err := v.openExport(ctx, w, []byte("recovery")); got != want || err != nil {
			t.Fatalf("open %s: %v %v, want %v", w.person, got, err, want)
		}
	}
	open(first, vaultv1.Outcome_OUTCOME_DONE)
	open(next, vaultv1.Outcome_OUTCOME_BUSY)
	unmount := v.Unmount
	v.Unmount = func(string) error { return unix.EBUSY }
	if got, err := v.closeExport(ctx, first); got != vaultv1.Outcome_OUTCOME_BUSY || err != nil {
		t.Fatalf("busy close: %v %v", got, err)
	}
	open(next, vaultv1.Outcome_OUTCOME_BUSY)
	if !f.mounts[ExportSpace(v.Images, first.person)] || f.opened[exportMapper(next.person)] {
		t.Fatal("a second request displaced the first vault or opened another mapping")
	}
	v.Unmount = unmount
	if err := v.CloseStaleExports(ctx); err != nil {
		t.Fatal(err)
	}
	open(next, vaultv1.Outcome_OUTCOME_DONE)
	if got, err := v.closeExport(ctx, next); got != vaultv1.Outcome_OUTCOME_DONE || err != nil {
		t.Fatalf("close: %v %v", got, err)
	}
}

func TestPrivateReadOnlyExport(t *testing.T) {
	v, f := newFake(t)
	ctx := context.Background()
	w := who{uid: testUID, person: "alice"}
	if err := os.MkdirAll(v.Images, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v.image(w.person), []byte("LUKS"), 0600); err != nil {
		t.Fatal(err)
	}
	f.formats[v.image(w.person)] = map[string]string{secretSlot: "personal", recoverySlot: "recovery"}
	var opened []string
	original := v.Run
	v.Run = func(ctx context.Context, keys [][]byte, name string, args ...string) error {
		if name == "cryptsetup" && args[0] == "open" {
			if !slices.Contains(args, "--readonly") {
				t.Fatal("not read-only")
			}
			opened = append(opened, slotOf(args))
		}
		return original(ctx, keys, name, args...)
	}
	v.ExportMount = v.Mount
	if outcome, err := v.openExport(ctx, w, []byte("personal")); outcome != vaultv1.Outcome_OUTCOME_WRONG_SECRET || err != nil {
		t.Fatalf("personal slot used: %v %v", outcome, err)
	}
	if outcome, err := v.openExport(ctx, w, []byte("recovery")); outcome != vaultv1.Outcome_OUTCOME_DONE || err != nil {
		t.Fatalf("open: %v %v", outcome, err)
	}
	where := ExportSpace(v.Images, w.person)
	if !f.mounts[where] || f.mounts[v.space(w.person)] || !f.opened[exportMapper(w.person)] {
		t.Fatal("export exposed as a normal session")
	}
	info, _ := os.Stat(v.Images)
	if info.Mode().Perm() != 0700 {
		t.Fatal("export parent visible to session")
	}
	for _, slot := range opened {
		if slot != recoverySlot && slot != spareRecoverySlot {
			t.Fatal("wrong slots")
		}
	}
	if outcome, err := v.closeExport(ctx, w); outcome != vaultv1.Outcome_OUTCOME_DONE || err != nil || f.mounts[where] || f.opened[exportMapper(w.person)] {
		t.Fatalf("not closed: %v %v", outcome, err)
	}
	if f.formats[v.image(w.person)][secretSlot] != "personal" || f.formats[v.image(w.person)][recoverySlot] != "recovery" {
		t.Fatal("export changed secrets")
	}
	f.mounts[v.space(w.person)] = true
	if outcome, _ := v.openExport(ctx, w, []byte("recovery")); outcome != vaultv1.Outcome_OUTCOME_BUSY {
		t.Fatal("opened a second mapping over an active filesystem")
	}
	delete(f.mounts, v.space(w.person))
	v.ExportMount = func(string, string) error { return errors.New("mount failed") }
	if outcome, err := v.openExport(ctx, w, []byte("recovery")); outcome != vaultv1.Outcome_OUTCOME_FAILED || err == nil || f.opened[exportMapper(w.person)] {
		t.Fatal("mapping left after mount error")
	}
}

func TestCloseStaleExportsLeavesNormalVaultOpen(t *testing.T) {
	v, f := newFake(t)
	ctx := t.Context()
	for _, id := range []string{"alice", "bob"} {
		dir := ExportSpace(v.Images, id)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		f.opened[exportMapper(id)] = true
	}
	f.mounts[ExportSpace(v.Images, "alice")] = true
	f.opened[mapper("carol")] = true
	f.mounts[v.space("carol")] = true
	if err := os.Symlink(v.space("carol"), ExportSpace(v.Images, "carol")); err != nil {
		t.Fatal(err)
	}
	if err := v.CloseStaleExports(ctx); err != nil {
		t.Fatal(err)
	}
	if f.opened[exportMapper("alice")] || f.opened[exportMapper("bob")] || f.mounts[ExportSpace(v.Images, "alice")] {
		t.Fatal("a temporary export remains open")
	}
	if !f.opened[mapper("carol")] || !f.mounts[v.space("carol")] {
		t.Fatal("an ordinary vault was closed")
	}
	if err := v.CloseStaleExports(ctx); err != nil {
		t.Fatal(err)
	}
}
