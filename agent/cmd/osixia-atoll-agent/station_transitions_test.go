package main

import (
	"context"
	"sync"
	"testing"
	"time"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

const transitionsUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

type virshFunc = func(context.Context, string) ([]byte, error)

func transitionsIslets(virsh virshFunc) *managedIslets {
	d := &managedIslet{uuid: transitionsUUID, owner: "p1"}
	d.ready.Store(true)
	return &managedIslets{
		domains: map[string]*managedIslet{"islet-00000001": d},
		domain:  func(context.Context, string, string) (virshFunc, error) { return virsh, nil },
	}
}

// A slow libvirt during the pause of the lock neither holds the state of
// the lock nor its unlock.
func TestStationLockAnswersDuringASlowPause(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	m := transitionsIslets(func(ctx context.Context, command string) ([]byte, error) {
		once.Do(func() { close(entered) })
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return []byte("state.state=3\n"), nil
	})
	l.Lock()
	paused := make(chan error, 1)
	go func() { paused <- m.pause(ctx, l) }()
	<-entered
	answered := make(chan error, 1)
	go func() {
		if l.State().Phase != agentv1.StationLock_PHASE_LOCKED {
			t.Error("lock not told")
		}
		answered <- l.Unlock(ctx, &vaults{known: true, state: &vaultv1.Response{}}, "")
	}()
	select {
	case err := <-answered:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("the unlock waited for libvirt")
	}
	close(release)
	if err := <-paused; err != nil {
		t.Fatal(err)
	}
}

// A start already running when the lock begins does not leave its islet
// running locked: the pause that follows the lock waits for it, then
// pauses it, and the unlock resumes it.
func TestStationLockPausesAStartRunningMeanwhile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var mu sync.Mutex
	state := "5"
	startEntered, releaseStart := make(chan struct{}), make(chan struct{})
	m := transitionsIslets(func(ctx context.Context, command string) ([]byte, error) {
		if command == "start" {
			close(startEntered)
			<-releaseStart
		}
		mu.Lock()
		defer mu.Unlock()
		switch command {
		case "start", "resume":
			state = "1"
		case "suspend":
			state = "3"
		}
		return []byte("state.state=" + state + "\n"), nil
	})
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	runs := make(chan struct{}, 4)
	l.changed = follow(ctx, func() {
		if err := m.pause(ctx, l); err != nil {
			t.Error(err)
		}
		if err := m.resume(ctx, l, "p1"); err != nil {
			t.Error(err)
		}
		runs <- struct{}{}
	})
	started := make(chan error, 1)
	go l.transition(func(phase agentv1.StationLock_Phase) {
		virsh, err := m.virsh(ctx, "islet-00000001", transitionsUUID)
		if err == nil {
			_, err = managedLifecycle(ctx, agentv1.Action_ACTION_MANAGED_ISLET_START, phase, virsh)
		}
		started <- err
	})
	<-startEntered
	l.Lock() // does not wait for the start
	if !l.Locked() {
		t.Fatal("not locked")
	}
	close(releaseStart)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	select {
	case <-runs:
	case <-ctx.Done():
		t.Fatal("islets not paused after the lock")
	}
	mu.Lock()
	if state != "3" {
		t.Fatalf("islet left in state %s while locked", state)
	}
	mu.Unlock()
	// A start that begins once locked is refused, libvirt untouched.
	l.transition(func(phase agentv1.StationLock_Phase) {
		if _, err := managedLifecycle(ctx, agentv1.Action_ACTION_MANAGED_ISLET_START, phase, func(context.Context, string) ([]byte, error) {
			t.Fatal("libvirt called for a refused start")
			return nil, nil
		}); err == nil {
			t.Fatal("started while locked")
		}
	})
	if err := l.Unlock(ctx, &vaults{known: true, state: &vaultv1.Response{}}, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-runs:
	case <-ctx.Done():
		t.Fatal("islets not resumed after the unlock")
	}
	mu.Lock()
	defer mu.Unlock()
	if state != "1" {
		t.Fatalf("islet not resumed: state %s", state)
	}
}

// A lock that begins while the islets resume keeps those not yet resumed
// for its own end.
func TestStationResumeStopsAtANewLock(t *testing.T) {
	ctx := context.Background()
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	resumes := 0
	m := transitionsIslets(func(_ context.Context, command string) ([]byte, error) {
		if command == "resume" {
			resumes++
			l.Lock()
		}
		return []byte("state.state=3\n"), nil
	})
	second := &managedIslet{uuid: "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff", owner: "p1"}
	second.ready.Store(true)
	m.domains["islet-00000002"] = second
	m.lockPaused = map[string]bool{"islet-00000001": true, "islet-00000002": true}
	if err := m.resume(ctx, l, "p1"); err != nil {
		t.Fatal(err)
	}
	if resumes != 1 || len(m.lockPaused) != 1 {
		t.Fatalf("resumed %d islets, %v left for the end of the new lock", resumes, m.lockPaused)
	}
}
