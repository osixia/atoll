package main

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// Locked, the copies, the memory sent to the swap and the transfers are
// refused; cancelling a transfer and reading the updates still pass.
func TestStationLockRefusesCopiesAndTransfers(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	var requests []agentv1.Action
	call := withStationLock(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		requests = append(requests, r.Action)
		return &agentv1.Response{}
	}, l, &vaults{known: true})
	l.Lock()
	for _, action := range []agentv1.Action{
		agentv1.Action_ACTION_MANAGED_ISLET_FREEZE, agentv1.Action_ACTION_MANAGED_ISLET_COPY_FIRMWARE,
		agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION, agentv1.Action_ACTION_MANAGED_ISLET_EXPORT_STAGE,
		agentv1.Action_ACTION_MANAGED_ISLET_RESTORE, agentv1.Action_ACTION_MANAGED_ISLET_DISCARD_FROZEN,
		agentv1.Action_ACTION_MANAGED_ISLET_RECLAIM, agentv1.Action_ACTION_EXPORT_POLICY,
		agentv1.Action_ACTION_IMPORT_POLICY, agentv1.Action_ACTION_RECOVER_PENDING_IMPORT,
		agentv1.Action_ACTION_CARRY_PERSON_REFERENCES,
	} {
		requests = nil
		r := call(context.Background(), &agentv1.Request{Action: action})
		if r.Error != errStationLocked.Error() || !slices.Equal(requests, []agentv1.Action{agentv1.Action_ACTION_SNAPSHOT}) {
			t.Fatalf("%s while locked: %q, %v", action, r.Error, requests)
		}
	}
	for _, action := range []agentv1.Action{agentv1.Action_ACTION_CANCEL_POLICY_TRANSFER, agentv1.Action_ACTION_ISLET_UPDATES} {
		requests = nil
		if r := call(context.Background(), &agentv1.Request{Action: action}); r.Error != "" || !slices.Equal(requests, []agentv1.Action{action}) {
			t.Fatalf("%s while locked: %q, %v", action, r.Error, requests)
		}
	}
}

// The lock cancels a transfer running rather than waiting for it, then
// waits for its real end before its preparation is done.
func TestStationPreparationCancelsATransfer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	tr := &policyTransfer{}
	entered, ended := make(chan struct{}), make(chan struct{})
	call := withStationLock(func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_EXPORT_POLICY {
			return &agentv1.Response{}
		}
		run, finish, err := tr.beginTransfer(ctx, "export")
		if err != nil {
			t.Error(err)
			return &agentv1.Response{}
		}
		defer finish()
		close(entered)
		<-run.Done()
		close(ended)
		return &agentv1.Response{Error: transferError(run.Err())}
	}, l, &vaults{known: true})
	exported := make(chan *agentv1.Response, 1)
	go func() { exported <- call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_EXPORT_POLICY}) }()
	<-entered
	settings := make(chan bool, 1)
	p := newStationPreparation(ctx, l, func() string { return "p1" }, func(context.Context, string) error {
		select {
		case <-ended:
		default:
			t.Error("copies stopped before the transfer ended")
		}
		return nil
	}, tr.cancelForLock, func(paused bool) { settings <- paused }, nil, nil, nil)
	l.changed = p.notify
	l.Lock()
	select {
	case paused := <-settings:
		if !paused {
			t.Fatal("preparation not done")
		}
	case <-ctx.Done():
		t.Fatal("the lock waited for the transfer")
	}
	if r := <-exported; r.Error != "Transfert annulé." {
		t.Fatalf("transfer: %q", r.Error)
	}
}

// A transfer being recorded is not cancelled by the lock: it ends by
// itself, and the lock waits for it.
func TestLockLetsARecordedTransferEnd(t *testing.T) {
	tr := &policyTransfer{}
	run, finish, err := tr.beginTransfer(t.Context(), "import")
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if err := tr.publishTransfer(run); err != nil {
		t.Fatal(err)
	}
	tr.cancelForLock()
	if run.Err() != nil {
		t.Fatal("recording interrupted by the lock")
	}
	tr.cancelForLock() // nothing running: nothing to do
}

// Locked, the updates are read without the work they do on the vault: a
// former version past its days stays, dropped at a read unlocked.
func TestLockedIsletUpdatesLeaveTheVault(t *testing.T) {
	owners, err := envlist.Open(filepath.Join(t.TempDir(), "environments.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := owners.Add(envlist.Identity{Person: "alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	domains := &managedIslets{domains: map[string]*managedIslet{entry.ID: {owner: "alice"}}}
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	l.Lock()
	call := withManagedIslets(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{IsletPrevious: []*agentv1.IsletPrevious{{Environment: entry.ID, Expired: true}}}
	}, domains, owners, func() string { return "alice" }, func() bool { return true }, l, managedUSBAccess{},
		func() policy.Policy { return policy.Policy{} }, func(string) error { return nil })
	r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_UPDATES})
	if len(r.IsletPrevious) != 1 || !r.IsletPrevious[0].Expired || r.IsletPrevious[0].Size != 0 {
		t.Fatalf("former versions while locked: %v", r.IsletPrevious)
	}
}
