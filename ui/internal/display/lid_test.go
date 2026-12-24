package display

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// lidScreens are screens whose wlopm and children only write what they are
// asked, the session begun.
func lidScreens(t *testing.T, outputs ...string) (l *labwcScreens, power func() []string, children func() int) {
	t.Helper()
	var mu sync.Mutex
	var calls []string
	started := 0
	l = &labwcScreens{children: map[string]context.CancelFunc{}, state: filepath.Join(t.TempDir(), "displays.json"), ctx: t.Context()}
	l.memo = &saved{}
	l.power = func(_ context.Context, args ...string) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, strings.Join(args, " "))
	}
	l.child = func(string, []string) { mu.Lock(); started++; mu.Unlock() }
	var list []string
	for _, name := range outputs {
		list = append(list, `{"name":"`+name+`","enabled":true}`)
	}
	if _, err := l.parseOutputs([]byte("[" + strings.Join(list, ",") + "]")); err != nil {
		t.Fatal(err)
	}
	return l, func() []string {
			mu.Lock()
			defer mu.Unlock()
			out := calls
			calls = nil
			return out
		}, func() int {
			mu.Lock()
			defer mu.Unlock()
			n := started
			started = 0
			return n
		}
}

func wantPower(t *testing.T, when string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("%s: %q, want %q", when, got, want)
	}
}

const (
	allOn    = "--on *"
	lidOff   = "--off eDP-1"
	othersOn = "--off eDP-1 --on *"
)

// TestLidTurnsItsScreenOff: closed, the built-in screen turns off and stays
// so, an external one keeping its own delay; opened, it comes back
// (ARCHITECTURE.md 11.1.3).
func TestLidTurnsItsScreenOff(t *testing.T) {
	event := func(string) {}
	inUse := idleLock{minutes: 10, event: event}
	l, power, children := lidScreens(t, "eDP-1", "HDMI-A-1")
	l.setLock(inUse)
	wantPower(t, "in use", power(), allOn)

	// The lid closes: paused, then locked, the same for the screens.
	paused := idleLock{lidClosed: true, event: event}
	l.setLock(paused)
	wantPower(t, "closed", power(), othersOn)
	l.setLock(paused)
	wantPower(t, "locked, still closed", power())
	// swayidle turned every screen on again at a key typed.
	l.idleLine("on", event)
	wantPower(t, "a key on the external keyboard", power(), lidOff)
	// kanshi laid the screens out after a plug.
	l.settled()
	wantPower(t, "a screen plugged in", power(), lidOff)

	// Unlocked on the external screen, the lid still closed.
	l.setLock(idleLock{minutes: 10, lidClosed: true, event: event})
	wantPower(t, "at work on the external screen", power(), othersOn)
	children()
	// Opened then: the inactivity before the lock goes on being counted.
	l.setLock(inUse)
	wantPower(t, "opened at work", power(), allOn)
	if n := children(); n != 0 {
		t.Fatalf("swayidle started again %d times: the lock by inactivity counts afresh", n)
	}
	l.idleLine("on", event)
	l.settled()
	wantPower(t, "opened", power())
}

// TestLidOpenedLocked: opened on the locked screen, it shows and its delay
// before turning off counts from there.
func TestLidOpenedLocked(t *testing.T) {
	l, power, children := lidScreens(t, "eDP-1")
	l.setLock(idleLock{lidClosed: true, event: func(string) {}})
	power()
	children()
	l.setLock(idleLock{event: func(string) {}})
	wantPower(t, "opened", power(), allOn)
	if children() != 1 {
		t.Fatal("the screen would stay on until a key")
	}
}

// TestLidClosedAtStart: told before the session of the interface runs, as at
// a restart, the lid counts from the first order.
func TestLidClosedAtStart(t *testing.T) {
	l, power, _ := lidScreens(t, "eDP-1", "DP-3")
	session := l.ctx
	l.ctx = nil
	l.setLock(idleLock{minutes: 10, lidClosed: true, event: func(string) {}})
	wantPower(t, "before the session", power())
	l.ctx = session
	l.restartIdle()
	wantPower(t, "the session begun", power(), othersOn)
}

// TestLidMovesFast: the last state wins, whatever the order the runs of
// wlopm end in.
func TestLidMovesFast(t *testing.T) {
	l, power, _ := lidScreens(t, "eDP-1")
	event := func(string) {}
	entered, leave := make(chan struct{}), make(chan struct{})
	record := l.power
	var once sync.Once
	l.power = func(ctx context.Context, args ...string) {
		once.Do(func() { close(entered); <-leave })
		record(ctx, args...)
	}
	done := make(chan struct{})
	go func() { l.setLock(idleLock{lidClosed: true, event: event}); close(done) }()
	<-entered
	opened := make(chan struct{})
	go func() { l.setLock(idleLock{minutes: 10, event: event}); close(opened) }()
	close(leave)
	<-done
	<-opened
	if got := power(); len(got) == 0 || got[len(got)-1] != allOn {
		t.Fatalf("ended with %q", got)
	}
}

// TestNoLidScreen: without a built-in screen, nothing turns off; a name that
// is not a connector never reaches a command.
func TestNoLidScreen(t *testing.T) {
	for _, outputs := range [][]string{{"HDMI-A-1", "DP-1"}, {"eDP-1; true"}, {"eDP *"}} {
		l, power, _ := lidScreens(t, outputs...)
		l.setLock(idleLock{lidClosed: true, event: func(string) {}})
		l.settled()
		wantPower(t, strings.Join(outputs, ","), power(), allOn)
	}
}

// TestUncovered: under a closed lid the built-in screen shows nothing, unless
// it is the only one.
func TestUncovered(t *testing.T) {
	builtin, external := Output{Name: "eDP-1", Builtin: true}, Output{Name: "DP-1"}
	if got := Uncovered([]Output{builtin, external}); len(got) != 1 || got[0].Name != "DP-1" {
		t.Fatalf("docked: %v", got)
	}
	if got := Uncovered([]Output{builtin}); len(got) != 1 {
		t.Fatal("no screen left")
	}
	if got := Uncovered([]Output{external}); len(got) != 1 {
		t.Fatal("without lid")
	}
}
