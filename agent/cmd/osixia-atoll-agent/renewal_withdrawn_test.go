package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// renewalIslet is an islet worked in, over its first version, with the
// renewal the agent authorized on its second one.
func renewalIslet(t *testing.T) (*managedIslets, *managedIslet, *envlist.List, *isletupdate.State, envlist.Entry) {
	t.Helper()
	dir := t.TempDir()
	owners, err := envlist.Open(filepath.Join(dir, "list.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := owners.Add(envlist.Identity{Person: "p1", Publisher: "osixia", Islet: "bureau", Version: "1", Image: strings.Repeat("a", 64)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := &managedIslet{uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", owner: e.Person}
	d.ready.Store(true)
	if err := owners.BindDomain(e.ID, d.owner, d.uuid, 64001); err != nil {
		t.Fatal(err)
	}
	if err := owners.Updated(e.ID, "1", false, true, isletfile.Limits{}, e.Image, ""); err != nil {
		t.Fatal(err)
	}
	if err := owners.SetManagedFresh(e.ID, d.owner, d.uuid, false); err != nil {
		t.Fatal(err)
	}
	state := isletupdate.OpenState(filepath.Join(dir, "updates.json"))
	if err := state.Prepare(e.ID, isletupdate.Prepared{From: "1", Version: "2", Image: strings.Repeat("b", 64), Renew: true}); err != nil {
		t.Fatal(err)
	}
	m := &managedIslets{domains: map[string]*managedIslet{e.ID: d}, prepared: state.Prepared, beginSwitch: state.Begin,
		finishSwitch: state.Switched, checkVersionChange: state.Check, withdrawRenewal: state.WithdrawRenewal,
		privateSpace: func(string) (string, error) { return "", errors.New("no space here") }}
	return m, d, owners, state, owners.Entries()[0]
}

// A renewal refused before it began never erases the work done since: the
// start of the islet withdraws it, whatever the interface asks again
// (ARCHITECTURE.md 12.9, « Reprise du changement de version »).
func TestStartWithdrawsRenewalNotBegun(t *testing.T) {
	m, d, owners, state, e := renewalIslet(t)
	started := false
	if _, err := m.start(t.Context(), d, owners, e.ID, func(context.Context, string) ([]byte, error) {
		if _, ok := state.Prepared(e.ID); ok {
			t.Error("started with a renewal still authorized")
		}
		started = true
		return nil, nil
	}); err != nil || !started {
		t.Fatal(started, err)
	}
	if err := m.switchVersion(t.Context(), e.ID, d, owners.Entries()[0]); err == nil || err.Error() != "no new version prepared for this islet" {
		t.Fatalf("a renewal of before the start: %v", err)
	}
}

// Not withdrawn, the islet does not start: its work would be at risk.
func TestStartRefusedWhenRenewalStays(t *testing.T) {
	m, d, owners, _, e := renewalIslet(t)
	m.withdrawRenewal = func(string) error { return errors.New("not saved") }
	if _, err := m.start(t.Context(), d, owners, e.ID, func(context.Context, string) ([]byte, error) {
		t.Error("started")
		return nil, nil
	}); err == nil {
		t.Fatal("no error")
	}
}

// A backup put back is work too.
func TestBackupRestoreWithdrawsRenewal(t *testing.T) {
	m, d, owners, state, e := renewalIslet(t)
	t.Setenv("PATH", t.TempDir())
	call := withManagedIslets(nil, m, owners, func() string { return d.owner }, func() bool { return true },
		nil, managedUSBAccess{}, func() policy.Policy { return policy.Policy{} }, nil)
	call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE, Environment: e.ID, Id: strings.Repeat("c", 32)})
	if _, ok := state.Prepared(e.ID); ok {
		t.Fatal("renewal still authorized over a restored backup")
	}
}

// One begun stays: only its end tells which disk the islet has.
func TestRenewalBegunIsKept(t *testing.T) {
	m, _, _, state, e := renewalIslet(t)
	if err := state.Begin(e.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.forgetRenewal(e.ID); err != nil {
		t.Fatal(err)
	}
	if p, ok := state.Prepared(e.ID); !ok || !p.Started || !m.switchUnfinished(e.ID) {
		t.Fatalf("lost: %+v", p)
	}
}

// The interface forgets its intent of a change never begun, and only of it.
func TestSwitchRefusalTellsWhetherItBegan(t *testing.T) {
	none, room := agentv1.ErrorCode_ERROR_CODE_UNSPECIFIED, agentv1.ErrorCode_ERROR_CODE_NO_ROOM
	switching := agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION
	for _, c := range []struct {
		name      string
		action    agentv1.Action
		begun     bool
		refusal   string
		code, got agentv1.ErrorCode
	}{
		{"never begun", switching, false, "refused", none, agentv1.ErrorCode_ERROR_CODE_SWITCH_REFUSED},
		{"no room", switching, false, "refused", room, room},
		{"begun", switching, true, "refused", none, none},
		{"begun, then no room", switching, true, "refused", room, none},
		{"done", switching, false, "", none, none},
		{"another request", agentv1.Action_ACTION_MANAGED_ISLET_RESET, false, "refused", room, room},
	} {
		call := withVersionChangeRefusal(func(context.Context, *agentv1.Request) *agentv1.Response {
			return &agentv1.Response{Error: c.refusal, ErrorCode: c.code}
		}, func(string) bool { return c.begun })
		if got := call(t.Context(), &agentv1.Request{Action: c.action, Environment: "islet-00000001"}); got.ErrorCode != c.got {
			t.Errorf("%s: %s, want %s", c.name, got.ErrorCode, c.got)
		}
	}
	// An unreadable history does not say that nothing began.
	m := &managedIslets{checkVersionChange: func() error { return isletupdate.ErrState }}
	if !m.switchUnfinished("islet-00000001") {
		t.Fatal("unreadable history taken for a change never begun")
	}
}

// libvirt, not the interface, says that the islet is off, and it stays so
// while its renewal is authorized.
func TestRenewalAuthorizedOnlyOff(t *testing.T) {
	m, d, _, _, e := renewalIslet(t)
	dir := t.TempDir()
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	virsh := func(state string) {
		t.Helper()
		script := "#!/bin/bash\ncase \"$4\" in\ndomname) echo " + agentipc.EnvironmentDomain(e.ID) + " ;;\ndomstats) echo state.state=" + state + " ;;\n*) exit 1 ;;\nesac\n"
		if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for state, want := range map[string]error{"1": errIsletRunning, "3": errIsletRunning, "9": errIsletUnavailable} {
		virsh(state)
		if _, err := m.holdStopped(e.ID); !errors.Is(err, want) {
			t.Fatalf("state %s: %v", state, err)
		}
		if !d.op.TryLock() {
			t.Fatal("left held")
		}
		d.op.Unlock()
	}
	virsh("5")
	release, err := m.holdStopped(e.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.op.TryLock() {
		t.Fatal("a start may come before the authorization")
	}
	// Busy: refused at once, the other islets waiting behind.
	began := time.Now()
	if _, err := m.holdStopped(e.ID); !errors.Is(err, errIsletUnavailable) || time.Since(began) > 5*time.Second {
		t.Fatal(err, time.Since(began))
	}
	release()
	if release, err := (*managedIslets)(nil).holdStopped(e.ID); err != nil {
		t.Fatal(err)
	} else {
		release()
	}
}
