package main

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The unlock does not wait behind a long operation on the vault: it gives
// up, the try not counted.
func TestUnlockDoesNotWaitBehindTheVault(t *testing.T) {
	defer func(wait time.Duration) { unlockWait = wait }(unlockWait)
	unlockWait = 10 * time.Millisecond
	v := &vaults{known: true, state: &vaultv1.Response{}}
	v.mu.Lock()
	err := v.CheckUnlock(context.Background(), "code")
	v.mu.Unlock()
	if !errors.Is(err, errVaultOccupied) || v.refused != 0 {
		t.Fatalf("check behind an operation: %v, %d refused", err, v.refused)
	}
	if err := v.CheckUnlock(context.Background(), "code"); err != nil {
		t.Fatalf("check once free: %v", err)
	}
}

// The service of the vaults unreached, the unlock is refused, never taken
// for a person without vault: the computer stays locked.
func TestUnlockRefusedWhileTheVaultIsUnreached(t *testing.T) {
	v := &vaults{person: func() string { return "p1" }, call: func(context.Context, *vaultv1.Request) (*vaultv1.Response, error) {
		return nil, errors.New("connection refused")
	}}
	if err := v.CheckUnlock(context.Background(), ""); !errors.Is(err, errVaultUnreached) {
		t.Fatalf("unlock without the service: %v", err)
	}
}

// The move of the references holds the vault from closing, not its mutex:
// the unlock still answers meanwhile.
func TestCarryReferencesDoesNotHoldTheVault(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	v := &vaults{known: true, state: &vaultv1.Response{Open: true}, person: func() string { return "p1" }}
	v.carryIslets = func(_ context.Context, person, action string) error {
		if person != "p1" || action != "to-vault" {
			t.Errorf("carried %s for %q", action, person)
		}
		close(entered)
		<-release
		return errors.New("stopped by the test")
	}
	carried := make(chan error, 1)
	go func() { carried <- v.carryReferences(context.Background(), false) }()
	<-entered
	if err := v.CheckUnlock(context.Background(), ""); err != nil {
		t.Fatalf("unlock during the move: %v", err)
	}
	if v.carrying.TryLock() {
		t.Fatal("the vault could close during the move")
	}
	close(release)
	if err := <-carried; err == nil {
		t.Fatal("move error lost")
	}
	if !v.carrying.TryLock() {
		t.Fatal("move still held after its end")
	}
	v.carrying.Unlock()
}

// Locked, the work on the vault is refused before it reaches the vault;
// the change of the code of unlocking still passes.
func TestStationLockRefusesWorkOnTheVault(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	var requests []agentv1.Action
	call := withStationLock(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		requests = append(requests, r.Action)
		return &agentv1.Response{}
	}, l, &vaults{known: true})
	l.Lock()
	for _, action := range []agentv1.Action{
		agentv1.Action_ACTION_CLOSE_VAULT, agentv1.Action_ACTION_REMOVE_VAULT,
		agentv1.Action_ACTION_PREPARE_VAULT_REMOVAL, agentv1.Action_ACTION_CARRY_PERSON_REFERENCES,
		agentv1.Action_ACTION_MANAGED_ISLET_RESOURCES,
	} {
		requests = nil
		r := call(context.Background(), &agentv1.Request{Action: action})
		if r.Error != errStationLocked.Error() || !slices.Equal(requests, []agentv1.Action{agentv1.Action_ACTION_SNAPSHOT}) {
			t.Fatalf("%s while locked: %q, %v", action, r.Error, requests)
		}
	}
	requests = nil
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_CHANGE_VAULT_SECRET}); r.Error != "" ||
		!slices.Equal(requests, []agentv1.Action{agentv1.Action_ACTION_CHANGE_VAULT_SECRET}) {
		t.Fatalf("change of the code while locked: %q, %v", r.Error, requests)
	}
}

// Locked, an islet seen off keeps its services until a state read unlocked.
func TestLockedStateKeepsTheServicesOfAnIsletSeenOff(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	d := &managedIslet{uuid: transitionsUUID, owner: "p1", companions: true}
	for _, phase := range []agentv1.StationLock_Phase{
		agentv1.StationLock_PHASE_PAUSED, agentv1.StationLock_PHASE_LOCKED, agentv1.StationLock_PHASE_OFF,
	} {
		l.mu.Lock()
		l.set(phase)
		l.mu.Unlock()
		d.stopCompanionsSeenOff(l)
		if !d.companions {
			t.Fatalf("services stopped in %s", phase)
		}
	}
}
