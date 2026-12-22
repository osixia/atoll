package main

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/agent/internal/vaultwork"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// suspendLayer stands for the suspension in the vault service, around the
// fakes of the other tests: RESUME checks the secret as VERIFY does, or the
// recovery key last given, and a suspended vault refuses what the service
// refuses.
type suspendLayer struct {
	mu          sync.Mutex
	suspended   bool
	recovery    string
	ops         []vaultv1.Operation
	failSuspend bool
	failResume  bool
	failRecover bool
}

func withSuspension(v *vaults) *suspendLayer {
	l := &suspendLayer{}
	inner := v.call
	v.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		l.mu.Lock()
		l.ops = append(l.ops, r.Operation)
		suspended := l.suspended
		l.mu.Unlock()
		state := func(outcome vaultv1.Outcome) (*vaultv1.Response, error) {
			response, err := inner(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_STATE, Uid: r.Uid, Person: r.Person})
			if err != nil {
				return nil, err
			}
			response.Outcome = outcome
			l.mu.Lock()
			response.Suspended = l.suspended
			l.mu.Unlock()
			return response, nil
		}
		switch r.Operation {
		case vaultv1.Operation_OPERATION_SUSPEND:
			if l.failSuspend {
				return state(vaultv1.Outcome_OUTCOME_FAILED)
			}
			l.mu.Lock()
			l.suspended = true
			l.mu.Unlock()
			return state(vaultv1.Outcome_OUTCOME_DONE)
		case vaultv1.Operation_OPERATION_RESUME:
			if l.failResume {
				return state(vaultv1.Outcome_OUTCOME_FAILED)
			}
			right := len(r.Recovery) > 0 && string(r.Recovery) == l.recovery
			if len(r.Secret) > 0 {
				checked, err := inner(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_VERIFY, Uid: r.Uid, Person: r.Person, Secret: r.Secret})
				if err != nil {
					return nil, err
				}
				right = checked.Outcome == vaultv1.Outcome_OUTCOME_DONE
			}
			if !right {
				return state(vaultv1.Outcome_OUTCOME_WRONG_SECRET)
			}
			l.mu.Lock()
			l.suspended = false
			l.mu.Unlock()
			return state(vaultv1.Outcome_OUTCOME_DONE)
		case vaultv1.Operation_OPERATION_STATE, vaultv1.Operation_OPERATION_VERIFY, vaultv1.Operation_OPERATION_TOKEN:
		default:
			if suspended {
				return state(vaultv1.Outcome_OUTCOME_BUSY)
			}
		}
		if r.Operation == vaultv1.Operation_OPERATION_RECOVER && l.failRecover {
			return state(vaultv1.Outcome_OUTCOME_FAILED)
		}
		response, err := inner(ctx, r)
		if err == nil && response.Outcome == vaultv1.Outcome_OUTCOME_DONE {
			switch r.Operation {
			case vaultv1.Operation_OPERATION_CREATE:
				l.recovery = string(r.Recovery)
			case vaultv1.Operation_OPERATION_RECOVER:
				l.recovery = string(r.NewRecovery)
			}
		}
		if response != nil {
			response.Suspended = suspended
		}
		return response, err
	}
	return l
}

func (l *suspendLayer) asked(op vaultv1.Operation) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Contains(l.ops, op)
}

func (l *suspendLayer) isSuspended() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.suspended
}

// createdVault is a vault of testVaults made with "right secret", its
// recovery code given back.
func createdVault(t *testing.T) (*vaults, string) {
	t.Helper()
	v, _, _ := testVaults(t)
	code, err := v.RecoveryCode()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Create(context.Background(), "right secret", false); err != nil {
		t.Fatal(err)
	}
	return v, code
}

// The option off, nothing of the suspension runs: the unlock checks the
// code (VERIFY), the recovery while locked recovers, as before.
func TestVaultSuspendOff(t *testing.T) {
	v, code := createdVault(t)
	l := withSuspension(v)
	ctx := context.Background()
	if err := v.Suspend(ctx); err != nil {
		t.Fatal(err)
	}
	if err := v.CheckUnlock(ctx, "wrong"); !errors.Is(err, errVaultWrong) {
		t.Fatalf("wrong: %v", err)
	}
	if err := v.CheckUnlock(ctx, "right secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.recover(ctx, code, "another secret", false, true); err != nil {
		t.Fatal(err)
	}
	if l.asked(vaultv1.Operation_OPERATION_SUSPEND) || l.asked(vaultv1.Operation_OPERATION_RESUME) || !l.asked(vaultv1.Operation_OPERATION_VERIFY) || v.keyCleared() {
		t.Fatalf("the suspension ran without the option: %v", l.ops)
	}
}

// With the option, the unlock gives the key back by the code itself: a
// wrong code counted, nothing given back; a failure of the resumption not
// counted, the vault still suspended; the right code resumes.
func TestVaultSuspendUnlock(t *testing.T) {
	v, _ := createdVault(t)
	v.suspendOn = true
	l := withSuspension(v)
	ctx := context.Background()
	if err := v.Suspend(ctx); err != nil || !l.isSuspended() || !v.keyCleared() {
		t.Fatalf("suspend: %v", err)
	}
	if err := v.CheckUnlock(ctx, "wrong"); !errors.Is(err, errVaultWrong) || v.refused != 1 || !l.isSuspended() {
		t.Fatalf("wrong: %v, %d refused", err, v.refused)
	}
	l.failResume = true
	if err := v.CheckUnlock(ctx, "right secret"); !errors.Is(err, errVaultResume) || v.refused != 1 || !l.isSuspended() {
		t.Fatalf("resumption failing: %v, %d refused", err, v.refused)
	}
	l.failResume = false
	if err := v.CheckUnlock(ctx, "right secret"); err != nil || v.refused != 0 || l.isSuspended() || v.keyCleared() {
		t.Fatalf("right: %v, %d refused", err, v.refused)
	}
	if l.asked(vaultv1.Operation_OPERATION_VERIFY) {
		// The VERIFY seen is the one the fake RESUME asks the inner fake.
		for i, op := range l.ops {
			if op == vaultv1.Operation_OPERATION_VERIFY {
				t.Fatalf("VERIFY asked by osixia-atoll-agent at %d: %v", i, l.ops)
			}
		}
	}
}

// The key of a vault opened by a PIN, or by a security key, is the one
// osixia-atoll-agent gets for the opening: the resumption takes it.
func TestVaultSuspendUnlockByPINAndKey(t *testing.T) {
	ctx := context.Background()
	t.Run("PIN", func(t *testing.T) {
		v, _, given := pinVaults(t)
		v.RecoveryCode()
		if err := v.Create(ctx, "1111", false); err != nil {
			t.Fatal(err)
		}
		v.suspendOn = true
		l := withSuspension(v)
		var resumedBy string
		call := v.call
		v.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
			if r.Operation == vaultv1.Operation_OPERATION_RESUME {
				resumedBy = string(r.Secret)
			}
			return call(ctx, r)
		}
		v.Suspend(ctx)
		if err := v.CheckUnlock(ctx, "2222"); !errors.Is(err, errVaultWrong) || !l.isSuspended() {
			t.Fatalf("wrong PIN: %v", err)
		}
		if err := v.CheckUnlock(ctx, "1111"); err != nil || l.isSuspended() || resumedBy != *given {
			t.Fatalf("right PIN: %v, resumed by %q, not the sealed key", err, resumedBy)
		}
	})
	t.Run("security key", func(t *testing.T) {
		v, key, _ := keyVaults(t)
		v.RecoveryCode()
		if err := v.Create(ctx, "1234", true); err != nil {
			t.Fatal(err)
		}
		v.suspendOn = true
		l := withSuspension(v)
		v.Suspend(ctx)
		if err := v.CheckUnlock(ctx, "9999"); !errors.Is(err, errVaultWrong) || !l.isSuspended() {
			t.Fatalf("wrong code of the key: %v", err)
		}
		if err := v.CheckUnlock(ctx, "1234"); err != nil || l.isSuspended() || key.held != 0 {
			t.Fatalf("right code of the key: %v", err)
		}
	})
}

// The recovery while locked resumes the vault by the recovery code before
// anything else; a wrong code is counted and resumes nothing; a recovery
// that fails after suspends the vault again.
func TestVaultSuspendRecover(t *testing.T) {
	v, code := createdVault(t)
	v.suspendOn = true
	l := withSuspension(v)
	l.recovery = code
	ctx := context.Background()
	v.Suspend(ctx)
	wrong, _ := v.newCode()
	if _, err := v.recover(ctx, wrong, "another secret", false, true); !errors.Is(err, errVaultWrongCode) || v.refused != 1 || !l.isSuspended() {
		t.Fatalf("wrong code: %v, %d refused", err, v.refused)
	}
	if l.asked(vaultv1.Operation_OPERATION_RECOVER) {
		t.Fatal("recovered past a wrong code")
	}
	l.failRecover = true
	if _, err := v.recover(ctx, code, "another secret", false, true); err == nil || !l.isSuspended() {
		t.Fatalf("recovery failing: %v, suspended %v", err, l.isSuspended())
	}
	l.failRecover = false
	l.ops = nil
	next, err := v.recover(ctx, code, "another secret", false, true)
	if err != nil || next == "" || l.isSuspended() {
		t.Fatalf("recover: %v", err)
	}
	if i, j := slices.Index(l.ops, vaultv1.Operation_OPERATION_RESUME), slices.Index(l.ops, vaultv1.Operation_OPERATION_RECOVER); i < 0 || j < i {
		t.Fatalf("not resumed first: %v", l.ops)
	}
	if err := v.CheckUnlock(ctx, "another secret"); err != nil {
		t.Fatalf("the new code: %v", err)
	}
}

// The administrator code recovers a suspended vault by the recovery key of
// its token, resumed first.
func TestVaultSuspendRecoverByAdministrator(t *testing.T) {
	dir := t.TempDir()
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	k := newAdminRecovery(a, filepath.Join(dir, "vaults"))
	if err := k.setCode("", "le code de l’atelier"); err != nil {
		t.Fatal(err)
	}
	exists, open := false, false
	var recovery, token []byte
	v := newVaults(1000, func() string { return "p1" }, testCodes)
	v.recovery, v.admin = k, a
	v.call = func(_ context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		out := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}
		switch r.Operation {
		case vaultv1.Operation_OPERATION_CREATE:
			exists, open, recovery, token = true, true, r.Recovery, r.Token
		case vaultv1.Operation_OPERATION_TOKEN:
			out.Token = token
		case vaultv1.Operation_OPERATION_RECOVER:
			if string(r.Recovery) != string(recovery) {
				out.Outcome = vaultv1.Outcome_OUTCOME_WRONG_SECRET
			} else {
				recovery, token = r.NewRecovery, r.Token
			}
		}
		out.Exists, out.Open = exists, open
		return out, nil
	}
	ctx := context.Background()
	if err := v.Create(ctx, "le secret de Marie", false); err != nil {
		t.Fatal(err)
	}
	v.suspendOn = true
	l := withSuspension(v)
	l.recovery = string(recovery)
	v.Suspend(ctx)
	if err := v.recoverByAdministrator(ctx, "faux", "", "un nouveau secret", false, true); !errors.Is(err, admin.ErrWrong) || !l.isSuspended() {
		t.Fatalf("a wrong code: %v", err)
	}
	if err := v.recoverByAdministrator(ctx, "le code de l’atelier", "", "un nouveau secret", false, true); err != nil || l.isSuspended() {
		t.Fatalf("recover: %v", err)
	}
	if i, j := slices.Index(l.ops, vaultv1.Operation_OPERATION_RESUME), slices.Index(l.ops, vaultv1.Operation_OPERATION_RECOVER); i < 0 || j < i {
		t.Fatalf("not resumed first: %v", l.ops)
	}
}

// A vault the service says suspended is resumed whatever the option, and
// locks the computer, its lock lost by a start of osixia-atoll-agent.
func TestVaultFoundSuspended(t *testing.T) {
	v, _ := createdVault(t)
	l := withSuspension(v)
	l.suspended = true
	found := make(chan struct{}, 4)
	v.foundSuspended = func() { found <- struct{}{} }
	v.known = false
	ctx := context.Background()
	v.State(ctx)
	select {
	case <-found:
	case <-time.After(5 * time.Second):
		t.Fatal("the computer not locked")
	}
	if err := v.CheckUnlock(ctx, "right secret"); err != nil || l.isSuspended() || !l.asked(vaultv1.Operation_OPERATION_RESUME) {
		t.Fatalf("not resumed without the option: %v", err)
	}
}

// The preparation suspends the vault once the space is set aside, the
// computer locked: never while only the lid is closed, never before the
// work lock is held and osixia-atoll-agent's own reading paused; a failure is tried
// again, the space not told set aside meanwhile.
func TestStationPreparationSuspends(t *testing.T) {
	fastPreparationRetry(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	l := newStationLock(nil, nil, nil)
	timers := &fakeTimers{}
	l.after = timers.after
	var mu sync.Mutex
	var steps []string
	step := func(s string) {
		mu.Lock()
		steps = append(steps, s)
		mu.Unlock()
	}
	fail := make(chan bool, 1)
	fail <- true
	suspended := make(chan struct{}, 8)
	p := newStationPreparation(ctx, l, func() string { return "p1" },
		func(context.Context, string) error { return nil }, nil,
		func(paused bool) { step("paused " + map[bool]string{true: "on", false: "off"}[paused]) },
		func(context.Context, uint64) error { return nil }, &workHold{dir: dir},
		func(context.Context) error {
			if _, err := vaultwork.Share(dir, "p1"); !errors.Is(err, vaultwork.ErrLocked) {
				t.Error("suspended without the work lock")
			}
			select {
			case <-fail:
				step("suspend failed")
				return errors.New("luksSuspend refused")
			default:
			}
			step("suspend")
			suspended <- struct{}{}
			return nil
		})
	l.changed = p.notify
	l.Lid(true)
	deadline := time.Now().Add(5 * time.Second)
	for !p.Prepared() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if !p.Prepared() || slices.Contains(steps, "suspend") || slices.Contains(steps, "suspend failed") {
		t.Fatalf("lid closed: prepared %v, %v", p.Prepared(), steps)
	}
	mu.Unlock()
	l.Lock()
	select {
	case <-suspended:
	case <-ctx.Done():
		t.Fatal("not suspended once locked")
	}
	for !p.Prepared() && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if i, j := slices.Index(steps, "suspend failed"), slices.Index(steps, "suspend"); i < 1 || j < i || steps[i-1] != "paused on" {
		t.Fatalf("steps %v", steps)
	}
}

// The state of the lock tells the key out of the memory.
func TestStationLockTellsTheKeyCleared(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	cleared := false
	l.keyCleared = func() bool { return cleared }
	l.Lock()
	if l.State().VaultKeyCleared {
		t.Fatal("cleared before")
	}
	cleared = true
	if s := l.State(); !s.VaultKeyCleared || s.Phase != agentv1.StationLock_PHASE_LOCKED {
		t.Fatalf("state %v", s)
	}
}
