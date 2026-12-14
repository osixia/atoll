package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestLockAcrossAgentRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	now := time.Unix(100000, 0)
	restart := func() *stationLock {
		l := newStationLock(nil, nil, nil)
		l.now = func() time.Time { return now }
		l.after = (&fakeTimers{}).after
		l.restoreLock(path)
		return l
	}
	first := restart()
	if first.Locked() {
		t.Fatal("locked without a marker")
	}
	first.Lock()
	off := first.State().OffAt
	now = now.Add(time.Minute)
	second := restart()
	if !second.Locked() || second.State().OffAt != off {
		t.Fatal("lock or deadline lost")
	}
	vault, _, _ := testVaults(t)
	if err := second.Unlock(t.Context(), vault, ""); err != nil {
		t.Fatal(err)
	}
	if restart().Locked() {
		t.Fatal("lock restored after unlock")
	}
	if err := os.WriteFile(path, []byte{1}, 0600); err != nil {
		t.Fatal(err)
	}
	if !restart().Locked() {
		t.Fatal("interrupted write released the screen")
	}
	now = now.Add(24 * time.Hour)
	if restart().phaseNow() != agentv1.StationLock_PHASE_OFF {
		t.Fatal("expired lock given more time")
	}
}

func TestRestartDuringLidGraceRequiresUnlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	first := newStationLock(nil, nil, nil)
	first.after = (&fakeTimers{}).after
	first.restoreLock(path)
	first.Lid(true)
	next := newStationLock(nil, nil, nil)
	next.after = (&fakeTimers{}).after
	next.restoreLock(path)
	next.Lid(false)
	if !next.Locked() {
		t.Fatal("lost the lock during lid grace")
	}
}
