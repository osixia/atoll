package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// fakeTimers runs the timers of a stationLock by hand.
type fakeTimers struct{ waiting []func() }

func (f *fakeTimers) after(_ time.Duration, fn func()) *time.Timer {
	f.waiting = append(f.waiting, fn)
	// A timer never firing by itself: Stop works on it.
	return time.NewTimer(time.Hour)
}

func (f *fakeTimers) fire() {
	w := f.waiting
	f.waiting = nil
	for _, fn := range w {
		fn()
	}
}

// TestStationLock: the lid pauses then locks, opened before it goes on;
// « Verrouiller » locks at once and closes the administrator mode; a long
// lock turns off; the code of unlocking ends it, counted as at the
// opening.
func TestStationLock(t *testing.T) {
	timers := &fakeTimers{}
	told, admin := 0, 0
	l := newStationLock(func() { told++ }, func() { admin++ }, nil)
	l.after = timers.after
	phase := func() agentv1.StationLock_Phase { return l.State().Phase }

	l.Lid(true)
	if phase() != agentv1.StationLock_PHASE_PAUSED || l.Locked() || l.State().LockedAt == 0 || told != 1 {
		t.Fatalf("lid closed: %v, told %d", l.State(), told)
	}
	l.Lid(false)
	if phase() != agentv1.StationLock_PHASE_UNSPECIFIED || admin != 0 {
		t.Fatalf("lid opened again: %v", l.State())
	}
	timers.fire()
	if phase() != agentv1.StationLock_PHASE_UNSPECIFIED {
		t.Fatal("the timer of a lid opened again locked")
	}
	l.Lid(true)
	timers.fire()
	if phase() != agentv1.StationLock_PHASE_LOCKED || !l.Locked() || admin != 1 || l.State().OffAt == 0 {
		t.Fatalf("lid closed long enough: %v, admin %d", l.State(), admin)
	}
	l.Lid(false)
	if !l.Locked() {
		t.Fatal("the lid opened unlocked")
	}

	v, _, _ := testVaults(t)
	verifying(v, "right secret")
	ctx := context.Background()
	v.RecoveryCode()
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	if err := l.Unlock(ctx, v, "wrong"); !errors.Is(err, errVaultWrong) || !l.Locked() || v.refused != 1 {
		t.Fatalf("wrong code: %v, locked %v, refused %d", err, l.Locked(), v.refused)
	}
	if err := l.Unlock(ctx, v, "right secret"); err != nil || l.Locked() || v.refused != 0 {
		t.Fatalf("right code: %v", err)
	}
	if err := l.Unlock(ctx, v, "right secret"); !errors.Is(err, errNotLocked) {
		t.Fatalf("not locked: %v", err)
	}

	l.Lock()
	if admin != 2 {
		t.Fatalf("locked from the menu: %v", l.State())
	}
	timers.fire()
	if phase() != agentv1.StationLock_PHASE_OFF || !l.Locked() {
		t.Fatalf("a long lock: %v", l.State())
	}
	if err := l.Unlock(ctx, v, "right secret"); err == nil {
		t.Fatal("unlocked while turning off")
	}
}

// TestStationLockRecover: locked, the recovery code ends the lock, the
// vault kept open, its codes replaced and the new recovery code given;
// counted with the codes of unlocking; at the start, the vault alone
// recovers, closed.
func TestStationLockRecover(t *testing.T) {
	l := newStationLock(func() {}, func() {}, nil)
	l.after = (&fakeTimers{}).after
	v, _, _ := testVaults(t)
	ctx := context.Background()
	code, _ := v.RecoveryCode()
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	call := withStationLock(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, l, v)
	recover := func(typed, secret string) *agentv1.Response {
		return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_RECOVER_VAULT, VaultRecovery: typed, VaultSecret: secret})
	}
	// Not locked: passed on, to the vault alone.
	if r := recover(code, "new secret"); r.Error != "" || r.VaultRecoveryCode != "" {
		t.Fatalf("not locked, passed on: %v", r)
	}
	l.Lock()
	if err := l.Unlock(ctx, v, "wrong"); !errors.Is(err, errVaultWrong) || v.refused != 1 {
		t.Fatalf("wrong code: %v", err)
	}
	if r := recover(strings.Repeat("Z", recoveryLength), "new secret"); r.Error != errVaultWrongCode.Error() || !l.Locked() || v.refused != 2 {
		t.Fatalf("wrong recovery code: %v, refused %d", r, v.refused)
	}
	r := recover(code, "new secret")
	if r.Error != "" || l.Locked() || r.VaultRecoveryCode == "" || r.VaultRecoveryCode == code || v.refused != 0 || !v.open.Load() {
		t.Fatalf("recovered: %v, locked %v, refused %d", r, l.Locked(), v.refused)
	}
	l.Lock()
	if err := l.Unlock(ctx, v, "right secret"); !errors.Is(err, errVaultWrong) {
		t.Fatalf("former code: %v", err)
	}
	if err := l.Unlock(ctx, v, "new secret"); err != nil {
		t.Fatalf("new code: %v", err)
	}
}

func TestStationLockWithoutVault(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	v, _, _ := testVaults(t)
	l.Lock()
	if err := l.Unlock(context.Background(), v, ""); err == nil || !l.Locked() {
		t.Fatalf("without vault: %v", err)
	}
}

func TestStationLockIgnoresPreviousTimers(t *testing.T) {
	timers := &fakeTimers{}
	l := newStationLock(nil, nil, nil)
	l.after = timers.after
	l.Lid(true)
	l.Lid(false)
	l.Lid(true)
	timers.waiting[0]()
	if phase := l.State().Phase; phase != agentv1.StationLock_PHASE_PAUSED {
		t.Fatalf("the previous lid timer changed the new pause: %v", phase)
	}
	timers.waiting[1]()
	if err := l.Unlock(context.Background(), changeVault(t), "right secret"); err != nil {
		t.Fatal(err)
	}
	l.Lock()
	timers.waiting[2]()
	if phase := l.State().Phase; phase != agentv1.StationLock_PHASE_LOCKED {
		t.Fatalf("the previous shutdown timer changed the new lock: %v", phase)
	}
}

func TestStationLockShutdownDuringVerification(t *testing.T) {
	timers := &fakeTimers{}
	l := newStationLock(nil, nil, nil)
	l.after = timers.after
	v, _, _ := testVaults(t)
	ctx := context.Background()
	v.RecoveryCode()
	if err := v.Create(ctx, "right secret", false); err != nil {
		t.Fatal(err)
	}
	verifying(v, "right secret")
	call := v.call
	v.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if r.Operation == vaultv1.Operation_OPERATION_VERIFY {
			timers.fire()
		}
		return call(ctx, r)
	}
	l.Lock()
	if err := l.Unlock(ctx, v, "right secret"); !errors.Is(err, errTurningOff) || l.State().Phase != agentv1.StationLock_PHASE_OFF {
		t.Fatalf("verification ended during shutdown: %v, state %v", err, l.State())
	}
}

// verifying answers OPERATION_VERIFY as the vault service does on an open
// vault whose secret is secret.
func verifying(v *vaults, secret string) {
	call := v.call
	v.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if r.Operation != vaultv1.Operation_OPERATION_VERIFY {
			return call(ctx, r)
		}
		outcome := vaultv1.Outcome_OUTCOME_DONE
		if string(r.Secret) != secret {
			outcome = vaultv1.Outcome_OUTCOME_WRONG_SECRET
		}
		return &vaultv1.Response{Outcome: outcome, Exists: true, Open: true}, nil
	}
}

// TestStationLockTurnOffNow: « Éteindre » on the locked screen ends the lock
// at once as its delay would, without code, keeping the choice of the
// updates; refused unless locked, the lid closed alone included.
func TestStationLockTurnOffNow(t *testing.T) {
	timers := &fakeTimers{}
	l := newStationLock(func() {}, func() {}, nil)
	l.after = timers.after
	call := withStationLock(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, l, nil)
	turnOff := func() *agentv1.Response {
		return call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_TURN_OFF_LOCKED})
	}
	if r := turnOff(); r.Error != errNotLocked.Error() || r.StationLock.Phase != agentv1.StationLock_PHASE_UNSPECIFIED {
		t.Fatalf("not locked: %v", r)
	}
	l.Lid(true)
	if r := turnOff(); r.Error != errNotLocked.Error() || r.StationLock.Phase != agentv1.StationLock_PHASE_PAUSED {
		t.Fatalf("the lid closed alone: %v", r)
	}
	l.Lid(false)
	l.Lock()
	revision := l.State().Revision
	r := turnOff()
	if r.Error != "" || r.StationLock.Phase != agentv1.StationLock_PHASE_OFF || r.StationLock.Revision == revision {
		t.Fatalf("turned off from the locked screen: %v", r)
	}
	// The timer of the delay, stopped, turns nothing off a second time.
	timers.fire()
	if r := turnOff(); r.Error != "" || r.StationLock.Phase != agentv1.StationLock_PHASE_OFF || r.StationLock.Revision != l.State().Revision {
		t.Fatalf("asked again while turning off: %v", r)
	}
}

// TestStationLockTurnOffUnanswered: the question of the power key left
// unanswered turns the computer off as the end of a lock does, the
// administrator mode closed, once; refused locked and the lid closed.
func TestStationLockTurnOffUnanswered(t *testing.T) {
	told, admin := 0, 0
	l := newStationLock(func() { told++ }, func() { admin++ }, nil)
	l.after = (&fakeTimers{}).after
	l.lockFile = filepath.Join(t.TempDir(), "locked")
	v := changeVault(t)
	call := withStationLock(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, l, v)
	turnOff := func() *agentv1.Response {
		return call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_TURN_OFF_UNANSWERED})
	}
	l.Lock()
	if r := turnOff(); r.Error != errStationLocked.Error() || r.StationLock.Phase != agentv1.StationLock_PHASE_LOCKED {
		t.Fatalf("locked: %v", r)
	}
	if err := l.Unlock(context.Background(), v, "right secret"); err != nil {
		t.Fatal(err)
	}
	l.Lid(true)
	if r := turnOff(); r.Error != errStationLocked.Error() || r.StationLock.Phase != agentv1.StationLock_PHASE_PAUSED {
		t.Fatalf("the lid closed: %v", r)
	}
	l.Lid(false)
	told, admin = 0, 0
	r := turnOff()
	if r.Error != "" || r.StationLock.Phase != agentv1.StationLock_PHASE_OFF || told != 1 || admin != 1 {
		t.Fatalf("unanswered: %v, told %d, administrator mode closed %d", r, told, admin)
	}
	revision := r.StationLock.Revision
	if r := turnOff(); r.Error != "" || r.StationLock.Revision != revision || told != 1 {
		t.Fatalf("asked again: %v, told %d", r, told)
	}
	if err := l.Unlock(context.Background(), v, "right secret"); !errors.Is(err, errTurningOff) {
		t.Fatalf("came back while turning off: %v", err)
	}
	// An agent started again meanwhile goes on turning off.
	again := newStationLock(nil, nil, nil)
	again.after = l.after
	again.restoreLock(l.lockFile)
	if again.phaseNow() != agentv1.StationLock_PHASE_OFF {
		t.Fatalf("after a restart of the agent: %v", again.phaseNow())
	}
}
