package display

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestIdleArgs: the screens off and the lock by inactivity in one swayidle,
// the screens darkened 30 s before the lock; staying awake, none of them
// (ARCHITECTURE.md 11.1.3, « Inactivité »).
func TestIdleArgs(t *testing.T) {
	event := func(string) {}
	got := strings.Join(idleArgs(5, idleLock{minutes: 10, event: event}), "|")
	want := swayidle + "|-w|timeout|300|" + wlopm + " --off '*'|resume|" + wlopm + " --on '*'; echo on|timeout|60|echo idle|resume|echo active|timeout|570|echo dim|resume|echo undim|timeout|600|echo lock"
	if got != want {
		t.Fatalf("got %s", got)
	}
	if args := idleArgs(5, idleLock{minutes: 10, awake: true, event: event}); args != nil {
		t.Fatalf("awake: %v", args)
	}
	if args := idleArgs(0, idleLock{}); args != nil {
		t.Fatalf("nothing: %v", args)
	}
	if got := strings.Join(idleArgs(0, idleLock{minutes: 2, event: event}), "|"); !strings.Contains(got, "timeout|90|echo dim") {
		t.Fatalf("lock alone: %s", got)
	}
}

// TestShorterIdleLock: a delay that shortens, in a public place, locks at
// once a computer inactive for longer already; the new swayidle counts the
// inactivity afresh (ARCHITECTURE.md 11.1.3, « Lieu public »).
func TestShorterIdleLock(t *testing.T) {
	locked := make(chan struct{}, 1)
	event := func(e string) {
		if e == "lock" {
			locked <- struct{}{}
		}
	}
	l := &labwcScreens{children: map[string]context.CancelFunc{}, state: filepath.Join(t.TempDir(), "displays.json")}
	l.setLock(idleLock{minutes: 10, event: event})
	l.idleLine("idle", event)
	l.mu.Lock()
	l.idleSince = time.Now().Add(-3 * time.Minute)
	l.mu.Unlock()
	l.setLock(idleLock{minutes: 2, event: event})
	select {
	case <-locked:
	case <-time.After(time.Second):
		t.Fatal("not locked at once")
	}
	l.mu.Lock()
	since := l.idleSince
	l.mu.Unlock()
	if !since.IsZero() {
		t.Fatal("inactivity kept past a new swayidle")
	}
	// In use: no lock.
	l.setLock(idleLock{minutes: 10, event: event})
	l.idleLine("idle", event)
	l.idleLine("active", event)
	l.setLock(idleLock{minutes: 2, event: event})
	select {
	case <-locked:
		t.Fatal("locked while in use")
	case <-time.After(100 * time.Millisecond):
	}
}
