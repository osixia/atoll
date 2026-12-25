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
	v := changeVault(t)
	v.mu.Lock()
	err := v.CheckUnlock(context.Background(), "right secret")
	v.mu.Unlock()
	if !errors.Is(err, errVaultOccupied) || v.refused != 0 {
		t.Fatalf("check behind an operation: %v, %d refused", err, v.refused)
	}
	if err := v.CheckUnlock(context.Background(), "right secret"); err != nil {
		t.Fatalf("check once free: %v", err)
	}
}

// The computer stays locked if the vault service cannot be reached.
func TestUnlockRefusedWhileTheVaultIsUnreached(t *testing.T) {
	v := &vaults{person: func() string { return "p1" }, call: func(context.Context, *vaultv1.Request) (*vaultv1.Response, error) {
		return nil, errors.New("connection refused")
	}}
	if err := v.CheckUnlock(context.Background(), ""); !errors.Is(err, errVaultUnreached) {
		t.Fatalf("unlock without the service: %v", err)
	}
}

// Locked, the work on the vault is refused before it reaches the vault, the
// change of the code of unlocking included.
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
		agentv1.Action_ACTION_CREATE_VAULT,
		agentv1.Action_ACTION_OPEN_VAULT,
		agentv1.Action_ACTION_CLOSE_VAULT,
		agentv1.Action_ACTION_AUTHORIZE_VAULT_CHANGE,
		agentv1.Action_ACTION_CHANGE_VAULT_SECRET,
		agentv1.Action_ACTION_MANAGED_ISLET_RESOURCES,
	} {
		requests = nil
		r := call(context.Background(), &agentv1.Request{Action: action})
		if r.Error != errStationLocked.Error() || !slices.Equal(requests, []agentv1.Action{agentv1.Action_ACTION_SNAPSHOT}) {
			t.Fatalf("%s while locked: %q, %v", action, r.Error, requests)
		}
	}
	requests = nil
	if r := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_CANCEL_VAULT_CHANGE}); r.Error != "" ||
		!slices.Equal(requests, []agentv1.Action{agentv1.Action_ACTION_CANCEL_VAULT_CHANGE}) {
		t.Fatalf("change of the code cancelled while locked: %q, %v", r.Error, requests)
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
