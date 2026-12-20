package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Done reports when waitWork has reached its blocking select, without polling.
type workWaitContext struct {
	context.Context
	seen chan struct{}
	once sync.Once
}

func (c *workWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.seen) })
	return c.Context.Done()
}

func TestStationWorkWaitsForAdmittedRequest(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	entered, release := make(chan struct{}), make(chan struct{})
	requestDone := make(chan struct{})
	call := withStationLock(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action == agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE {
			close(entered)
			<-release
		}
		return &agentv1.Response{}
	}, l, &vaults{known: true, state: &vaultv1.Response{}})
	go func() {
		defer close(requestDone)
		call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE})
	}()
	<-entered
	l.Lock()
	for _, action := range []agentv1.Action{
		agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE, agentv1.Action_ACTION_KEEP_ISLET_IMAGE,
		agentv1.Action_ACTION_SEND_FILES, agentv1.Action_ACTION_ADD_ISLET,
		agentv1.Action_ACTION_MANAGED_ISLET_START, agentv1.Action_ACTION_MANAGED_ISLET_CREATE,
		agentv1.Action_ACTION_MANAGED_ISLET_RESET, agentv1.Action_ACTION_REMOVE_ISLET,
		agentv1.Action_ACTION_PREVIEW_ISLET_CLEANUP, agentv1.Action_ACTION_CLEAN_ISLET_IMAGES,
	} {
		if r := call(context.Background(), &agentv1.Request{Action: action}); r.Error != errStationLocked.Error() {
			t.Fatalf("%s admitted after lock: %q", action, r.Error)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wait := &workWaitContext{Context: ctx, seen: make(chan struct{})}
	drained := make(chan error, 1)
	go func() { drained <- l.waitWork(wait) }()
	<-wait.seen
	select {
	case err := <-drained:
		t.Fatalf("reported drained before request returned: %v", err)
	default:
	}
	close(release)
	<-requestDone
	if err := <-drained; err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.work) != 0 {
		t.Fatal("completed request retained")
	}
}

func TestStationWorkTimeoutDoesNotReopenAccess(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	end, err := l.beginWork()
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	l.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.waitWork(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("wait: %v", err)
	}
	if !l.Locked() {
		t.Fatal("failed preparation reopened the station")
	}
	if _, err := l.beginWork(); !errors.Is(err, errStationLocked) {
		t.Fatalf("new work after failed wait: %v", err)
	}
}

func TestStationWorkRejectsAnObsoletePreparation(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	end, err := l.beginWork()
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	l.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wait := &workWaitContext{Context: ctx, seen: make(chan struct{})}
	drained := make(chan error, 1)
	go func() { drained <- l.waitWork(wait) }()
	<-wait.seen
	if err := l.Unlock(ctx, &vaults{known: true, state: &vaultv1.Response{}}, ""); err != nil {
		t.Fatal(err)
	}
	l.Lock()
	end()
	if err := <-drained; err == nil {
		t.Fatal("an old preparation was accepted for a later lock")
	}
	if err := l.waitWork(ctx); err != nil {
		t.Fatalf("new preparation: %v", err)
	}
}

func TestStationPreparationDoesNotDelayUnlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	copyEntered, copyCancelled, releaseCopy := make(chan struct{}), make(chan struct{}), make(chan struct{})
	settings := make(chan bool, 2)
	p := newStationPreparation(ctx, l, func() string { return "p1" }, func(copyCtx context.Context, owner string) error {
		if owner != "p1" {
			t.Errorf("stopped another person's copies: %q", owner)
		}
		close(copyEntered)
		<-copyCtx.Done()
		close(copyCancelled)
		<-releaseCopy
		return copyCtx.Err()
	}, nil, func(paused bool) { settings <- paused }, nil, nil, nil)
	l.changed = p.notify
	l.Lock()
	select {
	case <-copyEntered:
	case <-ctx.Done():
		t.Fatal("copy stop not started")
	}
	// The copy has not released its files yet. Unlock must still return,
	// cancel the obsolete preparation and queue resuming settings access.
	if err := l.Unlock(ctx, &vaults{known: true, state: &vaultv1.Response{}}, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-copyCancelled:
	case <-ctx.Done():
		t.Fatal("old preparation not cancelled")
	}
	close(releaseCopy)
	select {
	case paused := <-settings:
		if paused {
			t.Fatal("old preparation paused settings after unlocking")
		}
	case <-ctx.Done():
		t.Fatal("settings not resumed")
	}
}

func TestStationPreparationKeepsAccessOpenIfCopiesHaveNotStopped(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	l.Lock()
	unavailable := errors.New("copy still owns its files")
	p := &stationPreparation{station: l, person: func() string { return "p1" },
		stopCopies: func(context.Context, string) error { return unavailable },
		setPaused:  func(bool) { t.Fatal("prepared while a copy still owns files") },
	}
	if err := p.prepare(context.Background()); !errors.Is(err, unavailable) {
		t.Fatalf("copy failure: %v", err)
	}
	if !l.Locked() {
		t.Fatal("failed preparation unlocked the computer")
	}
}

func TestStationLockTellsTheSpaceSetAside(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	l.Lock()
	p := &stationPreparation{station: l, person: func() string { return "p1" },
		stopCopies: func(context.Context, string) error { return nil }, setPaused: func(bool) {}}
	told := make(chan struct{}, 1)
	l.followAside(p.Prepared, func() { told <- struct{}{} })
	if l.State().SpaceSetAside {
		t.Fatal("set aside before the preparation")
	}
	if err := p.prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-told:
	case <-time.After(5 * time.Second):
		t.Fatal("the space set aside not told")
	}
	if !l.State().SpaceSetAside {
		t.Fatal("not told set aside once prepared")
	}
	if err := l.Unlock(context.Background(), &vaults{known: true, state: &vaultv1.Response{}}, ""); err != nil {
		t.Fatal(err)
	}
	if l.State().SpaceSetAside {
		t.Fatal("still set aside once unlocked")
	}
}

// preparedWithin runs the preparation of the lock of l, during meanwhile,
// and gives how long it took.
func preparedWithin(t *testing.T, l *stationLock, during func()) time.Duration {
	t.Helper()
	p := &stationPreparation{station: l, person: func() string { return "p1" },
		stopCopies: func(context.Context, string) error { return nil }, setPaused: func(bool) {}}
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- p.prepare(context.Background()) }()
	if during != nil {
		during()
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("preparation never ended")
	}
	if !p.Prepared() {
		t.Fatal("not set aside")
	}
	return time.Since(start)
}

func TestStationPreparationWaitsForTheInterface(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	l.interfaceWait = 5 * time.Second
	l.Lock()
	revision := l.State().Revision
	took := preparedWithin(t, l, func() {
		time.Sleep(100 * time.Millisecond)
		// A release for another lock changes nothing.
		if err := l.spaceReleased(revision + 1); err == nil {
			t.Error("a release for another lock taken")
		}
		if err := l.spaceReleased(revision); err != nil {
			t.Error(err)
		}
	})
	if took < 100*time.Millisecond || took >= 5*time.Second {
		t.Fatalf("set aside after %s, not at the release", took)
	}
}

func TestStationPreparationGoesOnWithoutTheInterface(t *testing.T) {
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	l.interfaceWait = 200 * time.Millisecond
	l.Lock()
	if took := preparedWithin(t, l, nil); took < 150*time.Millisecond {
		t.Fatalf("set aside after %s, without waiting for the interface", took)
	}
	// Tried again, it does not wait once more.
	if took := preparedWithin(t, l, nil); took > 100*time.Millisecond {
		t.Fatalf("waited again %s", took)
	}
}
