package main

import (
	"context"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// testStartGuard gives a guard of 5 minutes, its timers kept to fire by hand.
func testStartGuard(open *bool) (*startScreenGuard, *[]*fakeTimer, *int) {
	timers := &[]*fakeTimer{}
	offs := new(int)
	now := time.UnixMilli(1_000_000)
	g := newStartScreenGuard(func() int { return 5 }, func() bool { return *open }, func() {})
	g.now = func() time.Time { return now }
	g.after = func(d time.Duration, f func()) stopper {
		tm := &fakeTimer{after: d, fire: f}
		*timers = append(*timers, tm)
		return tm
	}
	g.shutdown = func() { *offs++ }
	return g, timers, offs
}

// Nothing waits before the start screen speaks; then the last minute comes
// four minutes after, and the computer turns off at its end.
func TestStartScreenLeftAlone(t *testing.T) {
	open := false
	g, timers, offs := testStartGuard(&open)
	if len(*timers) != 0 || g.OffAt() != 0 {
		t.Fatal("waiting before the start screen spoke")
	}
	g.Activity(false)
	if len(*timers) != 1 || (*timers)[0].after != 4*time.Minute {
		t.Fatalf("timers %+v", *timers)
	}
	(*timers)[0].fire()
	if g.OffAt() != time.UnixMilli(1_000_000).Add(5*time.Minute).UnixMilli() {
		t.Fatalf("last minute at %d", g.OffAt())
	}
	(*timers)[1].fire()
	if *offs != 1 {
		t.Fatal("not turned off")
	}
}

// A key during the last minute cancels it; busy, nothing waits; a session
// opened ends the wait, even at the end of a timer already due.
func TestStartScreenActivityAndSession(t *testing.T) {
	open := false
	g, timers, offs := testStartGuard(&open)
	g.Activity(false)
	(*timers)[0].fire()
	g.Activity(false)
	if g.OffAt() != 0 || !(*timers)[1].stopped {
		t.Fatal("last minute not cancelled")
	}
	(*timers)[1].fire()
	if *offs != 0 {
		t.Fatal("turned off after a key")
	}
	g.Activity(true)
	if !(*timers)[2].stopped || len(*timers) != 3 {
		t.Fatal("waiting while busy")
	}
	g.Activity(false)
	(*timers)[3].fire()
	open = true
	(*timers)[4].fire()
	if *offs != 0 {
		t.Fatal("turned off with a session open")
	}
	open = false
	g.Activity(false)
	g.SessionOpened()
	(*timers)[5].fire()
	if *offs != 0 || g.OffAt() != 0 {
		t.Fatal("waiting after a session opened")
	}
	// A session open, the start screen speaking waits nothing.
	open = true
	g.Activity(false)
	if len(*timers) != 6 {
		t.Fatal("waiting with a session open")
	}
}

// An organization file taken holds the wait while it is applied, then
// starts it again.
func TestStartScreenBusyWithOrganizationFile(t *testing.T) {
	open := false
	g, timers, _ := testStartGuard(&open)
	g.Activity(false)
	waitingDuring := true
	call := withStartScreenGuard(func(context.Context, *agentv1.Request) *agentv1.Response {
		g.mu.Lock()
		waitingDuring = g.waiting
		g.mu.Unlock()
		return &agentv1.Response{}
	}, g)
	call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_USE_ORGANIZATION_FILE})
	g.mu.Lock()
	waiting := g.waiting
	g.mu.Unlock()
	if waitingDuring || !waiting || !(*timers)[0].stopped {
		t.Fatal("the wait not held while the file is applied", waitingDuring, waiting)
	}
}

// During an enrollment nothing turns off: no wait after a key nor after
// the organization file is read, a wait under way ended, and none at a
// timer already due; the wait comes back once no enrollment holds.
func TestStartScreenEnrollment(t *testing.T) {
	open, enrolling := false, false
	g, timers, offs := testStartGuard(&open)
	g.enrolling = func() bool { return enrolling }
	g.Activity(false)
	(*timers)[0].fire()
	if g.OffAt() == 0 {
		t.Fatal("no last minute")
	}
	// Begun during the last minute.
	enrolling = true
	(*timers)[1].fire()
	if *offs != 0 || g.OffAt() != 0 {
		t.Fatal("turned off when an enrollment began")
	}
	g.Activity(false)
	call := withStartScreenGuard(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, g)
	call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_USE_ORGANIZATION_FILE})
	call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_START_ACTIVITY})
	g.Recheck()
	for _, tm := range *timers {
		if !tm.stopped {
			tm.fire()
		}
	}
	if len(*timers) != 2 || *offs != 0 || g.OffAt() != 0 {
		t.Fatalf("waiting during an enrollment: %d timers", len(*timers))
	}

	// After a restart, still enrolling: nothing waits.
	restarted, timers, offs := testStartGuard(&open)
	restarted.enrolling = func() bool { return enrolling }
	restarted.Activity(false)
	if len(*timers) != 0 {
		t.Fatal("waiting after a restart during an enrollment")
	}
	// The next start, the computer handed over.
	enrolling = false
	restarted.Activity(false)
	if len(*timers) != 1 {
		t.Fatal("wait not back once enrolled")
	}
	(*timers)[0].fire()
	(*timers)[1].fire()
	if *offs != 1 {
		t.Fatal("not turned off once enrolled")
	}
}
