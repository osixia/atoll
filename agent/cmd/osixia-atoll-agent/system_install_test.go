package main

import (
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/isletupdate"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

type installFixture struct {
	*systemInstall
	days      int
	at        time.Time
	bootID    string
	onDisk    bool
	told      atomic.Int32
	readyAt   time.Time
	commitOne string
}

// A version ready at readyAt, with three days to restart.
func newInstallFixture(t *testing.T) *installFixture {
	t.Helper()
	f := &installFixture{days: 3, at: time.Unix(1_800_000_000, 0), bootID: "one", onDisk: true, commitOne: strings.Repeat("a", 64)}
	f.readyAt = f.at
	state := isletupdate.OpenState(filepath.Join(t.TempDir(), "islet-updates.json"))
	f.systemInstall = newSystemInstall(state, func() policy.Computer {
		return policy.Computer{UpdateInstallDays: &policy.Setting[int]{Value: f.days}}
	}, func() { f.told.Add(1) })
	f.systemInstall.published = func(isletupdate.Boot) bool { return f.onDisk }
	f.systemInstall.boot = func() string { return f.bootID }
	f.systemInstall.now = func() time.Time { return f.at }
	t.Cleanup(func() { f.wakeAt(false, time.Time{}, time.Time{}) })
	f.check(t, state.Installed(f.at.Add(-24*time.Hour)))
	f.check(t, state.Ready("2", f.commitOne, "b"))
	f.check(t, state.Published(f.at, f.bootID))
	return f
}

func (f *installFixture) check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *installFixture) running() *time.Timer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.timer
}

func (f *installFixture) want(t *testing.T, after time.Duration, soon, blocked bool) {
	t.Helper()
	f.at = f.readyAt.Add(after)
	s := f.State()
	if s.GetUntilUnix() != f.readyAt.Add(72*time.Hour).Unix() || s.GetSoon() != soon || s.GetBlocked() != blocked || (f.refuses() != nil) != blocked {
		t.Fatalf("after %v: %v", after, s)
	}
}

func (f *installFixture) free(t *testing.T, why string) {
	t.Helper()
	if s := f.State(); s != nil || f.refuses() != nil {
		t.Fatalf("%s: %v", why, s)
	}
}

func TestInstallDelay(t *testing.T) {
	f := newInstallFixture(t)
	f.want(t, 0, false, false)
	f.want(t, 48*time.Hour-time.Second, false, false)
	f.want(t, 48*time.Hour, true, false)
	f.want(t, 72*time.Hour-time.Second, true, false)
	f.want(t, 72*time.Hour, true, true)

	// A later version takes the place of the first: same delay, and none
	// while it is being published.
	f.check(t, f.state.Ready("3", strings.Repeat("b", 64), "b"))
	f.onDisk = false
	f.free(t, "being prepared")
	f.onDisk = true
	f.check(t, f.state.Published(f.at, f.bootID))
	f.want(t, 72*time.Hour, true, true)

	f.days = 0
	f.free(t, "without a setting")
	f.days = 3

	// Restarted without trying it: the person did what was asked.
	f.bootID = "two"
	f.free(t, "after a restart")
	f.bootID = ""
	f.free(t, "a start that cannot be told")
	f.bootID = "one"

	// Failed, it blocks no more; the next version has its whole delay.
	f.check(t, f.state.BootResult(f.at, strings.Repeat("b", 64), false))
	f.free(t, "after a failed trial")
	f.check(t, f.state.Ready("4", f.commitOne, "b"))
	f.free(t, "ready, not published")
	f.check(t, f.state.Published(f.at, f.bootID))
	f.readyAt = f.at
	f.want(t, 0, false, false)
	f.check(t, f.state.BootResult(f.at, f.commitOne, true))
	f.free(t, "installed")
}

func TestInstallDelayClock(t *testing.T) {
	f := newInstallFixture(t)
	// Forward by mistake, then right again.
	f.want(t, 1000*time.Hour, true, true)
	f.told.Store(0)
	f.wake()
	if f.told.Load() != 1 {
		t.Fatal("the clock set, the interface not told")
	}
	f.want(t, time.Hour, false, false)
	// Before the beginning: the delay runs again from there, for good.
	f.at = f.readyAt.Add(-1000 * time.Hour)
	if s := f.State(); s.GetBlocked() || s.GetUntilUnix() != f.at.Add(72*time.Hour).Unix() {
		t.Fatal(s)
	}
	f.readyAt = f.at
	f.want(t, 72*time.Hour, true, true)
	// Without a delay, the clock wakes nobody.
	f.days = 0
	f.free(t, "without a setting")
	f.told.Store(0)
	f.wake()
	if f.told.Load() != 0 {
		t.Fatal("told without a delay")
	}
}

// One timer, to the next change alone.
func TestInstallDelayTimer(t *testing.T) {
	f := newInstallFixture(t)
	f.at = f.readyAt.Add(72*time.Hour - 200*time.Millisecond)
	f.State()
	timer := f.running()
	f.State()
	if timer == nil || f.running() != timer && f.told.Load() == 0 {
		t.Fatal("another timer for the same moment")
	}
	for end := time.Now().Add(5 * time.Second); f.told.Load() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not told at the end of the delay")
		}
	}
	f.want(t, 72*time.Hour, true, true)
	if f.running() != nil {
		t.Fatal("a timer past the end")
	}
}

func TestInstallRefusalAudit(t *testing.T) {
	f := newInstallFixture(t)
	f.at = f.readyAt.Add(100 * time.Hour)
	wantLines(t, journalLines(t, "islet-refused", func() {
		for range 5 {
			_ = f.refuses()
		}
	}), "islet-refused reason=restart-needed version=2", "islet-refused reason=restart-needed version=2 repeated=4")
}

// Past the delay, an islet that is off stays off; those open keep running,
// one paused comes back with its work, and closing stays possible.
func TestInstallDelayIslets(t *testing.T) {
	f := newRoomIslets(t)
	f.set(50*gib, 50*gib)
	install := newInstallFixture(t)
	install.at = install.readyAt.Add(100 * time.Hour)
	f.m.install = install.systemInstall
	if r := f.call(t.Context(), &agentv1.Request{}); !r.GetSystemInstall().GetBlocked() || f.state(0) != "1" {
		t.Fatalf("open: %v", r)
	}
	f.ask(0, pauseIslet)
	if err := f.ask(0, startIslet); err != "" || f.state(0) != "1" {
		t.Fatalf("paused: %q", err)
	}
	f.write(f.islets[1].uuid+".state", "5")
	if err := f.ask(1, startIslet); err != errRestartNeeded.Error() || f.state(1) != "5" {
		t.Fatalf("off: %q", err)
	}
	if r := f.call(contextWithRelaunch(t), &agentv1.Request{Action: startIslet, Environment: f.ids[1]}); r.GetError() == errRestartNeeded.Error() {
		t.Fatal("an islet open, starting again after a restart of its guest, refused")
	}
	if err := f.ask(0, closeIslet); err != "" {
		t.Fatalf("closing: %q", err)
	}
}

func contextWithRelaunch(t *testing.T) context.Context {
	return context.WithValue(t.Context(), relaunchKey{}, true)
}
