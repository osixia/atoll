package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/isletupdate"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

func lidStation(t *testing.T) *stationLock {
	t.Helper()
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	return l
}

func shut(closed bool) func() bool { return func() bool { return closed } }

// TestLidAside: nobody works under a closed lid once paused or locked;
// unlocked on an external screen, or started closed in a dock, somebody does.
func TestLidAside(t *testing.T) {
	l := lidStation(t)
	l.knowLid(true, shut(true))
	if s := l.State(); !s.LidClosed || !s.HasLid || s.Phase != agentv1.StationLock_PHASE_UNSPECIFIED || l.LidAside() {
		t.Fatalf("started closed: %v", s)
	}
	l.Lock()
	if !l.LidAside() {
		t.Fatal("locked in the dock, nobody works")
	}
	if err := l.end(l.revisionNow()); err != nil || l.LidAside() || !l.State().LidClosed {
		t.Fatal("unlocked on the external screen: at work", err)
	}
	l.Lid(false)
	if l.State().LidClosed {
		t.Fatal("opened")
	}
	l.Lid(true)
	if !l.LidAside() || l.phaseNow() != agentv1.StationLock_PHASE_PAUSED {
		t.Fatal("closed at work: paused at once, as before")
	}
	l.Lid(false)
	if l.LidAside() || l.phaseNow() != agentv1.StationLock_PHASE_UNSPECIFIED {
		t.Fatal("opened again at once")
	}
	// Locked, the lid moves without changing the lock.
	l.Lock()
	before := l.State()
	l.Lid(true)
	if s := l.State(); !s.LidClosed || s.Revision != before.Revision || s.OffAt != before.OffAt {
		t.Fatalf("the lid changed the lock: %v, then %v", before, s)
	}
	l.Lid(false)
	if l.LidAside() || !l.Locked() {
		t.Fatal("opened: still locked, somebody there")
	}
}

func TestNoLid(t *testing.T) {
	l := lidStation(t)
	l.knowLid(false, shut(true))
	l.Lock()
	if l.State().LidClosed || l.LidAside() {
		t.Fatal("a lid without switch")
	}
}

// TestLidAcrossAgentRestart: the lid is read again, the lock kept.
func TestLidAcrossAgentRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	first := lidStation(t)
	first.restoreLock(path)
	first.knowLid(true, shut(false))
	first.Lid(true)
	next := lidStation(t)
	next.restoreLock(path)
	next.knowLid(true, shut(true))
	if !next.Locked() || !next.LidAside() {
		t.Fatal("restarted under a closed lid")
	}
}

// TestDownloadWaitsForLid: only the download from the network, before it is
// handed off, stops; the rest goes on, and past the oldest age it does too.
func TestDownloadWaitsForLid(t *testing.T) {
	l := lidStation(t)
	l.knowLid(true, shut(false))
	overdue := false
	for _, tc := range []struct {
		name                 string
		transfer, background bool
		handedOff, overdue   bool
		stops                bool
	}{
		{name: "download", transfer: true, background: true, stops: true},
		{name: "key read or written", transfer: true},
		{name: "search"},
		{name: "handed off", transfer: true, background: true, handedOff: true},
		{name: "oldest age reached", transfer: true, background: true, overdue: true},
	} {
		overdue = tc.overdue
		ops := &systemOperations{away: func() bool { return l.LidAside() && !overdue }}
		ctx, end, ok := ops.begin(t.Context(), time.Minute, tc.transfer)
		if !ok {
			t.Fatal("operation unavailable")
		}
		if tc.background {
			ops.inBackground()
		}
		if tc.handedOff {
			ops.endTransfer()
		}
		ops.deferDownload()
		if ctx.Err() != nil || ops.waits() {
			t.Fatalf("%s: stopped the lid open", tc.name)
		}
		l.Lid(true)
		ops.deferDownload()
		if stopped := ctx.Err() != nil; stopped != tc.stops || ops.deferred() != tc.stops || ops.waits() != tc.stops {
			t.Fatalf("%s: stopped %t, deferred %t", tc.name, stopped, ops.deferred())
		}
		// Opened at once: this one is over, the next one passes.
		l.Lid(false)
		if ops.waits() || ops.deferred() != tc.stops {
			t.Fatalf("%s: opened again", tc.name)
		}
		end()
		if ops.deferred() {
			t.Fatalf("%s: kept past its end", tc.name)
		}
		ctx, end, ok = ops.begin(t.Context(), time.Minute, true)
		if !ok {
			t.Fatal("the next download refused")
		}
		ops.inBackground()
		ops.deferDownload()
		if ctx.Err() != nil {
			t.Fatalf("%s: the next download stopped the lid open", tc.name)
		}
		end()
	}
	// Begun as the lid closes, it waits too; unlocked under it, it passes.
	ops := &systemOperations{away: l.LidAside}
	_, end, _ := ops.begin(t.Context(), time.Minute, true)
	defer end()
	l.Lid(true)
	ops.inBackground()
	if !ops.waits() {
		t.Fatal("begun under the lid")
	}
	if err := l.end(l.revisionNow()); err != nil || ops.waits() {
		t.Fatal("at work on an external screen", err)
	}
}

// TestOverdueDownload: the oldest age of the computer (updateMaxAge) ends the
// wait for the lid, as does a state that cannot be read.
func TestOverdueDownload(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	u := &isletUpdates{state: isletupdate.OpenState(filepath.Join(t.TempDir(), "updates.json")), now: func() time.Time { return now }}
	if _, err := u.state.Plan(now, policy.Computer{}, []isletupdate.Offer{{Environment: "islet-1", Version: "2", Size: 1}}); err != nil {
		t.Fatal(err)
	}
	if u.overdue(policy.Computer{}) {
		t.Fatal("overdue the first day")
	}
	now = now.Add(31 * 24 * time.Hour)
	if !u.overdue(policy.Computer{}) {
		t.Fatal("not overdue past 30 days")
	}
}
