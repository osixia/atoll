package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

func TestUnfinishedVersionChange(t *testing.T) {
	owners, err := envlist.Open(filepath.Join(t.TempDir(), "list.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := owners.Add(envlist.Identity{Person: "p1", Publisher: "osixia", Islet: "internet", Version: "1", Image: strings.Repeat("a", 64)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := &managedIslets{}
	if a, b := m.versionChangePending(owners, e.ID); a || b {
		t.Fatal("idle islet blocked")
	}
	m.prepared = func(id string) (isletupdate.Prepared, bool) { return isletupdate.Prepared{Started: true}, id == e.ID }
	if a, b := m.versionChangePending(owners, e.ID); !a || b {
		t.Fatal("unfinished switch ignored")
	}
	m.prepared = nil
	if err := owners.Renewed(e.ID, "2", false, false, isletfile.Limits{}, strings.Repeat("b", 64), "", true, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := owners.BeginRevert(e.ID); err != nil {
		t.Fatal(err)
	}
	if a, b := m.versionChangePending(owners, e.ID); a || !b {
		t.Fatal("unfinished revert ignored")
	}
	for _, a := range []agentv1.Action{agentv1.Action_ACTION_MANAGED_ISLET_START, agentv1.Action_ACTION_MANAGED_ISLET_RESET, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE, agentv1.Action_ACTION_DROP_PREVIOUS_ISLET} {
		if !versionChangeConflicts(a) {
			t.Fatalf("unsafe action allowed: %v", a)
		}
	}
	for _, a := range []agentv1.Action{agentv1.Action_ACTION_MANAGED_ISLET_STATE, agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN, agentv1.Action_ACTION_MANAGED_ISLET_KILL} {
		if versionChangeConflicts(a) {
			t.Fatalf("observation or shutdown blocked: %v", a)
		}
	}
}

// A return to the former version begun before the days the policy keeps it
// is finished, even past them; one asked after is refused, and the cleanup
// of expired versions leaves alone the one a return stands on
// (ARCHITECTURE.md 12.9, « Reprise du changement de version »).
func TestRevertResumedPastKeptDays(t *testing.T) {
	p := policy.Policy{Islets: map[string]policy.Islet{"travail": {Image: "osixia/debian", PreviousDays: &policy.Setting[int]{Value: 2, Imposed: true}}}}
	kept := time.Unix(1_000_000, 0)
	before, after := kept.Add(47*time.Hour), kept.Add(48*time.Hour)
	renewed := func(t *testing.T) (*envlist.List, string, string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "list.json")
		owners, err := envlist.Open(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		e, err := owners.Add(envlist.Identity{Person: "p1", Publisher: "osixia", Islet: "debian", Instance: "travail", Version: "1", Image: strings.Repeat("a", 64)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := owners.Renewed(e.ID, "2", false, false, isletfile.Limits{}, strings.Repeat("b", 64), "", true, kept.Unix()); err != nil {
			t.Fatal(err)
		}
		return owners, e.ID, path
	}
	entry := func(t *testing.T, owners *envlist.List, id string) envlist.Entry {
		t.Helper()
		for _, e := range owners.Entries() {
			if e.ID == id {
				return e
			}
		}
		t.Fatal("islet lost")
		return envlist.Entry{}
	}
	m := &managedIslets{}
	// Interrupted, then resumed after a restart, still within the days.
	t.Run("resumed before the deadline", func(t *testing.T) {
		owners, id, path := renewed(t)
		if previousExpired(p, entry(t, owners, id), before) {
			t.Fatal("refused within its days")
		}
		first, err := owners.BeginRevert(id)
		if err != nil {
			t.Fatal(err)
		}
		again, err := envlist.Open(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if previousExpired(p, entry(t, again, id), before) || !m.versionChangeBusy(again, id) {
			t.Fatal("interrupted return not resumed")
		}
		if nonce, err := again.BeginRevert(id); err != nil || nonce != first {
			t.Fatalf("resumed under another operation: %q, %v", nonce, err)
		}
		if err := again.Reverted(id); err != nil {
			t.Fatal(err)
		}
		if e := entry(t, again, id); e.Version != "1" || e.Previous != nil || m.versionChangeBusy(again, id) {
			t.Fatalf("return not finished: %+v", e)
		}
	})
	// Begun within the days, interrupted, the days past meanwhile: it ends,
	// and only then may nothing be left to drop.
	t.Run("resumed past the deadline", func(t *testing.T) {
		owners, id, path := renewed(t)
		if previousExpired(p, entry(t, owners, id), before) {
			t.Fatal("refused within its days")
		}
		if _, err := owners.BeginRevert(id); err != nil {
			t.Fatal(err)
		}
		again, err := envlist.Open(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		e := entry(t, again, id)
		if previousExpired(p, e, after) {
			t.Fatal("a return begun in time refused past the days")
		}
		// The cleanup waits: the version stays kept.
		if !m.versionChangeBusy(again, id) {
			t.Fatal("cleanup allowed during the return")
		}
		if err := again.Reverted(id); err != nil {
			t.Fatal(err)
		}
		e = entry(t, again, id)
		if e.Version != "1" || e.Image != strings.Repeat("a", 64) || e.Previous != nil {
			t.Fatalf("return not finished: %+v", e)
		}
		if m.versionChangeBusy(again, id) || previousExpired(p, e, after) {
			t.Fatal("finished return still holding the islet")
		}
	})
	// Never begun before the deadline: refused, as before.
	t.Run("asked past the deadline", func(t *testing.T) {
		owners, id, _ := renewed(t)
		if !previousExpired(p, entry(t, owners, id), after) {
			t.Fatal("a new return accepted past the days")
		}
		if m.versionChangeBusy(owners, id) {
			t.Fatal("an expired version held from the cleanup")
		}
	})
}

// A return the agent never began is refused for good, coded so that the
// interface forgets its intent; one it began is never refused so.
func TestRevertRefusedForGood(t *testing.T) {
	p := policy.Policy{Islets: map[string]policy.Islet{"travail": {Image: "osixia/debian", PreviousDays: &policy.Setting[int]{Value: 2, Imposed: true}}}}
	kept := time.Unix(1_000_000, 0)
	old, current := strings.Repeat("a", 64), strings.Repeat("b", 64)
	entry := envlist.Entry{ID: "islet-00000001", Instance: "travail", Publisher: "osixia", PublisherIslet: "debian", Version: "2", Image: current,
		Previous: &envlist.Previous{Version: "1", Image: old, KeptUnix: kept.Unix()}}
	forGood := func(r *agentv1.Response) bool {
		return r != nil && r.Error != "" && r.ErrorCode == agentv1.ErrorCode_ERROR_CODE_REVERT_REFUSED
	}
	if r, done := revertCheck(p, entry, old, "1", kept.Add(47*time.Hour)); r != nil || done {
		t.Fatalf("return within its days refused: %v", r)
	}
	if r, _ := revertCheck(p, entry, old, "1", kept.Add(48*time.Hour)); !forGood(r) {
		t.Fatalf("new return past the days: %v", r)
	}
	if r, _ := revertCheck(p, entry, current, "2", kept); !forGood(r) {
		t.Fatalf("another version: %v", r)
	}
	none := entry
	none.Previous = nil
	if r, _ := revertCheck(p, none, old, "1", kept); !forGood(r) {
		t.Fatalf("no former version: %v", r)
	}
	if r, done := revertCheck(p, none, current, "2", kept); r != nil || !done {
		t.Fatalf("a return already ended: %v %v", r, done)
	}
	begun := entry
	begun.Previous = &envlist.Previous{Version: "1", Image: old, KeptUnix: kept.Unix(), RevertID: "00"}
	if r, done := revertCheck(p, begun, old, "1", kept.Add(48*time.Hour)); r != nil || done {
		t.Fatalf("a return begun refused past the days: %v", r)
	}
	if r, _ := revertCheck(p, begun, current, "2", kept); r == nil || forGood(r) {
		t.Fatalf("a return begun refused for good: %v", r)
	}
}
