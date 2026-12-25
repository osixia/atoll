package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/vaultwork"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// A request whose handler returned, its connection lost, leaves a worker of
// the vault service on the space: the preparation waits for the end of the
// work itself, then the service refuses new work until the unlock.
func TestStationPreparationWaitsForTheWorkOfTheService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	worker, err := vaultwork.Share(dir, "p1")
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	l := newStationLock(nil, nil, nil)
	timers := &fakeTimers{}
	l.after = timers.after
	settings := make(chan bool, 4)
	hold := &workHold{dir: dir}
	p := newStationPreparation(ctx, l, func() string { return "p1" },
		func(context.Context, string) error { return nil }, nil, func(paused bool) { settings <- paused }, nil, hold, nil, nil)
	l.changed = p.notify
	l.Lock()
	select {
	case <-settings:
		t.Fatal("prepared while a worker of the service still works")
	case <-time.After(300 * time.Millisecond):
	}
	worker.Close()
	select {
	case paused := <-settings:
		if !paused {
			t.Fatal("settings not paused")
		}
	case <-ctx.Done():
		t.Fatal("not prepared once the work ended")
	}
	if _, err := vaultwork.Share(dir, "p1"); !errors.Is(err, vaultwork.ErrLocked) {
		t.Fatalf("new work admitted while locked: %v", err)
	}
	if err := l.Unlock(ctx, changeVault(t), "right secret"); err != nil {
		t.Fatal(err)
	}
	// Let go at once by the unlock, before the preparation runs again.
	s, err := vaultwork.Share(dir, "p1")
	if err != nil {
		t.Fatalf("work refused after the unlock: %v", err)
	}
	s.Close()
	if paused := <-settings; paused {
		t.Fatal("settings still paused after the unlock")
	}
	// Turning off lets it go too: the islets close.
	l.Lock()
	if paused := <-settings; !paused {
		t.Fatal("not prepared again")
	}
	timers.fire()
	if l.State().Phase != agentv1.StationLock_PHASE_OFF {
		t.Fatalf("phase %s", l.State().Phase)
	}
	s, err = vaultwork.Share(dir, "p1")
	if err != nil {
		t.Fatalf("work refused while turning off: %v", err)
	}
	s.Close()
	if p.Prepared() {
		t.Fatal("still set aside while turning off")
	}
}

func fastPreparationRetry(t *testing.T) {
	retry, most := preparationRetry, preparationRetryMax
	preparationRetry, preparationRetryMax = 10*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() { preparationRetry, preparationRetryMax = retry, most })
}

// A pause libvirt does not confirm leaves the space as it is, and the
// preparation tries again, without a change of the lock, until it is.
func TestStationPreparationTriesAgainUntilTheIsletsArePaused(t *testing.T) {
	fastPreparationRetry(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	settings := make(chan bool, 4)
	var tries atomic.Int32
	confirmed := make(chan struct{})
	p := newStationPreparation(ctx, l, func() string { return "p1" },
		func(context.Context, string) error { return nil }, nil, func(paused bool) { settings <- paused },
		func(_ context.Context, revision uint64) error {
			if revision != l.revisionNow() {
				t.Errorf("pause confirmed for revision %d, lock at %d", revision, l.revisionNow())
			}
			if tries.Add(1) < 4 {
				// The work lock is not taken before the pause is confirmed.
				if s, err := vaultwork.Share(dir, "p1"); err != nil {
					t.Errorf("work lock taken before the pause: %v", err)
				} else {
					s.Close()
				}
				return errors.New("La mise en pause de l’îlot n’a pas pu être confirmée.")
			}
			close(confirmed)
			return nil
		}, &workHold{dir: dir}, nil, nil)
	l.changed = p.notify
	l.Lock()
	select {
	case <-confirmed:
	case <-ctx.Done():
		t.Fatalf("not tried again: %d tries", tries.Load())
	}
	if paused := <-settings; !paused {
		t.Fatal("settings not paused")
	}
	// Set aside just after the confirmation answers.
	for !p.Prepared() && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if !p.Prepared() {
		t.Fatal("not set aside once paused")
	}
	if _, err := vaultwork.Share(dir, "p1"); !errors.Is(err, vaultwork.ErrLocked) {
		t.Fatalf("work admitted once set aside: %v", err)
	}
	if err := l.Unlock(ctx, changeVault(t), "right secret"); err != nil {
		t.Fatal(err)
	}
	if p.Prepared() {
		t.Fatal("still set aside after the unlock")
	}
}

// Never set aside while the pause stays unconfirmed: nothing changes for
// the space, the vault service keeps working on it.
func TestStationPreparationNeverWithoutPause(t *testing.T) {
	fastPreparationRetry(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	var tries atomic.Int32
	p := newStationPreparation(ctx, l, func() string { return "p1" },
		func(context.Context, string) error { return nil }, nil,
		func(paused bool) { t.Error("settings paused without the pause of the islets") },
		func(context.Context, uint64) error { tries.Add(1); return errors.New("libvirt unavailable") },
		&workHold{dir: dir}, nil, nil)
	l.changed = p.notify
	l.Lock()
	for tries.Load() < 3 {
		select {
		case <-ctx.Done():
			t.Fatal("not tried again")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if p.Prepared() {
		t.Fatal("set aside without the pause")
	}
	s, err := vaultwork.Share(dir, "p1")
	if err != nil {
		t.Fatalf("work refused without a preparation: %v", err)
	}
	s.Close()
}

// A request admitted before the lock, longer than any bound of the
// preparation, is waited for to its end, which wakes the preparation.
func TestStationPreparationWaitsForALongRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	end, err := l.beginWork()
	if err != nil {
		t.Fatal(err)
	}
	settings := make(chan bool, 1)
	var once sync.Once
	p := newStationPreparation(ctx, l, func() string { return "p1" },
		func(context.Context, string) error { return nil }, nil, func(paused bool) { settings <- paused },
		func(context.Context, uint64) error { return nil }, &workHold{dir: t.TempDir()}, nil, nil)
	l.changed = p.notify
	l.Lock()
	select {
	case <-settings:
		t.Fatal("set aside during the request")
	case <-time.After(200 * time.Millisecond):
	}
	once.Do(end)
	select {
	case paused := <-settings:
		if !paused {
			t.Fatal("not set aside after the request")
		}
		// The settings pause just before the space is said set aside.
		for !p.Prepared() {
			select {
			case <-ctx.Done():
				t.Fatal("not set aside after the request")
			case <-time.After(time.Millisecond):
			}
		}
	case <-ctx.Done():
		t.Fatal("the end of the request did not wake the preparation")
	}
}

// The pause of the islets is confirmed for the lock of now only: a lock
// that ended, or a later one, pauses them again first.
func TestManagedIsletsConfirmPause(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var mu sync.Mutex
	state, suspends := "1", 0
	m := transitionsIslets(func(_ context.Context, command string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		switch command {
		case "suspend":
			suspends++
			state = "3"
		case "resume":
			state = "1"
		}
		return []byte("state.state=" + state + "\n"), nil
	})
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	l.Lock()
	first := l.revisionNow()
	if err := m.confirmPause(ctx, l, first); err != nil {
		t.Fatal(err)
	}
	if err := m.confirmPause(ctx, l, first); err != nil || suspends != 1 {
		t.Fatalf("confirmed again: %v, %d suspends", err, suspends)
	}
	if err := l.Unlock(ctx, changeVault(t), "right secret"); err != nil {
		t.Fatal(err)
	}
	if err := m.resume(ctx, l, "p1"); err != nil {
		t.Fatal(err)
	}
	if err := m.confirmPause(ctx, l, first); !errors.Is(err, errStationWorkChanged) {
		t.Fatalf("an ended lock confirmed: %v", err)
	}
	l.Lock()
	if err := m.confirmPause(ctx, l, l.revisionNow()); err != nil || suspends != 2 {
		t.Fatalf("later lock: %v, %d suspends", err, suspends)
	}
}
