package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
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
	if err := owners.Renewed(e.ID, "2", false, false, strings.Repeat("b", 64), "", true, 100); err != nil {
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
