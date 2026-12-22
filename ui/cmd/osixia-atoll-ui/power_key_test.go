package main

import (
	"errors"
	"testing"
	"time"
)

// fakeTimer is a timer of the test, fired by hand.
type fakeTimer struct {
	wait    time.Duration
	f       func()
	stopped bool
}

func (t *fakeTimer) Stop() bool { t.stopped = true; return true }

func newTestQuestion(turnOff func() error) (*powerQuestion, *[]*fakeTimer, *[]PowerKeyState) {
	timers := &[]*fakeTimer{}
	told := &[]PowerKeyState{}
	q := newPowerQuestion(turnOff, func(s PowerKeyState) { *told = append(*told, s) })
	start := time.UnixMilli(1_000_000)
	q.now = func() time.Time { return start }
	q.after = func(d time.Duration, f func()) stopper {
		t := &fakeTimer{wait: d, f: f}
		*timers = append(*timers, t)
		return t
	}
	return q, timers, told
}

// A press asks, never turns off at once; without an answer, the computer
// turns off at the end of the 60 seconds, once.
func TestPowerKeyUnanswered(t *testing.T) {
	offs := 0
	q, timers, told := newTestQuestion(func() error { offs++; return nil })
	q.Ask()
	if offs != 0 || len(*timers) != 1 || (*timers)[0].wait != 60*time.Second {
		t.Fatal("not asked first", offs, *timers)
	}
	if s := q.State(); s.OffAt != 1_000_000+60_000 || s.Off {
		t.Fatal(s)
	}
	// Pressed again: the same question, its countdown going on.
	q.Ask()
	if len(*timers) != 1 || q.State().OffAt != 1_000_000+60_000 || len(*told) != 2 {
		t.Fatal("countdown started again", *timers, *told)
	}
	(*timers)[0].f()
	if offs != 1 || !q.State().Off {
		t.Fatal("not turned off without an answer", offs, q.State())
	}
	(*timers)[0].f()
	if err := q.Confirm(); err == nil || offs != 1 {
		t.Fatal("turned off twice", offs)
	}
}

// « Annuler » keeps the computer on: the countdown of that question does
// nothing, and a new press asks anew.
func TestPowerKeyCancelled(t *testing.T) {
	offs := 0
	q, timers, told := newTestQuestion(func() error { offs++; return nil })
	q.Ask()
	q.Cancel()
	if !(*timers)[0].stopped || q.State() != (PowerKeyState{}) || (*told)[len(*told)-1] != (PowerKeyState{}) {
		t.Fatal("not cancelled", *told)
	}
	(*timers)[0].f()
	if offs != 0 {
		t.Fatal("turned off once cancelled")
	}
	q.Ask()
	if len(*timers) != 2 || q.State().OffAt == 0 {
		t.Fatal("not asked anew")
	}
	if err := q.Confirm(); err != nil || offs != 1 || !(*timers)[1].stopped {
		t.Fatal("« Éteindre » did not turn off", err, offs)
	}
}

// « Éteindre » without a question does nothing; a refusal to turn off
// ends the question, the computer on.
func TestPowerKeyRefused(t *testing.T) {
	q, timers, told := newTestQuestion(func() error { return errors.New("refused") })
	if err := q.Confirm(); err == nil {
		t.Fatal("turned off without a question")
	}
	q.Ask()
	(*timers)[0].f()
	if q.State() != (PowerKeyState{}) || (*told)[len(*told)-1] != (PowerKeyState{}) {
		t.Fatal("question kept after a refusal", *told)
	}
}

// While the space moves into the vault, the key asks nothing, as
// « Éteindre » is not offered.
func TestPowerKeyNotAllowed(t *testing.T) {
	q, timers, _ := newTestQuestion(func() error { return nil })
	q.allowed = func() bool { return false }
	q.Ask()
	if len(*timers) != 0 || q.State().OffAt != 0 {
		t.Fatal("asked while not allowed")
	}
	var none *powerQuestion
	none.Ask()
	none.Cancel()
	if none.Confirm() == nil || none.State() != (PowerKeyState{}) {
		t.Fatal("a window without question")
	}
}

// The socket of the bars of the start tells the power key alone.
func TestStartTarget(t *testing.T) {
	pressed := make(chan struct{}, 2)
	open := startTarget(func() { pressed <- struct{}{} })
	open("home", "", "")
	open("power", "", "")
	select {
	case <-pressed:
	case <-time.After(time.Second):
		t.Fatal("power key not told")
	}
	select {
	case <-pressed:
		t.Fatal("another target told as the power key")
	case <-time.After(20 * time.Millisecond):
	}
	startTarget(nil)("power", "", "")
}
