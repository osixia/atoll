package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// fakeSessionSeat is logind with the session of a person appearing once
// started, shown once activated.
type fakeSessionSeat struct {
	mu        sync.Mutex
	sessions  map[uint32]dbus.ObjectPath
	active    dbus.ObjectPath
	activated []dbus.ObjectPath
	refuse    bool
}

func (s *fakeSessionSeat) SessionOf(_ context.Context, uid uint32) (dbus.ObjectPath, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.sessions[uid]; ok {
		return p, nil
	}
	return "/", nil
}

func (s *fakeSessionSeat) ActiveIs(session dbus.ObjectPath) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active == session, nil
}

func (s *fakeSessionSeat) Activate(_ context.Context, session dbus.ObjectPath) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activated = append(s.activated, session)
	if !s.refuse {
		s.active = session
	}
	return nil
}

func (s *fakeSessionSeat) Wait(ctx context.Context) bool {
	<-ctx.Done()
	return false
}

type handoverRun struct {
	mu    sync.Mutex
	steps []string
}

func (r *handoverRun) add(step string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.steps = append(r.steps, step)
}

func newHandover(seat *fakeSessionSeat, run *handoverRun, freshErr error) *sessionHandover {
	return &sessionHandover{
		seat: seat, wait: time.Millisecond,
		fresh: func(_ context.Context, person string, uid int) error {
			run.add("fresh " + person)
			return freshErr
		},
		start: func(_ context.Context, unit string) error {
			run.add("start " + unit)
			seat.mu.Lock()
			seat.sessions[30000] = "/org/freedesktop/login1/session/_32"
			seat.mu.Unlock()
			return nil
		},
		stop: func(_ context.Context, unit string) error { run.add("stop " + unit); return nil },
	}
}

// The home emptied, the session started, brought to the screen, then only
// the window stopped.
func TestSessionHandover(t *testing.T) {
	seat := &fakeSessionSeat{sessions: map[uint32]dbus.ObjectPath{}, active: "/org/freedesktop/login1/session/c1"}
	run := &handoverRun{}
	h := newHandover(seat, run, nil)
	anne := servedAccount{uid: 30000, gid: 30000, name: "osixia-atoll-anne"}
	if err := h.run(context.Background(), "anne", anne); err != nil {
		t.Fatal(err)
	}
	want := []string{"fresh anne", "start osixia-atoll-session@30000.service", "stop osixia-atoll-start.service"}
	if len(run.steps) != len(want) {
		t.Fatalf("steps %v", run.steps)
	}
	for i := range want {
		if run.steps[i] != want[i] {
			t.Fatalf("steps %v", run.steps)
		}
	}
	if seat.active != "/org/freedesktop/login1/session/_32" {
		t.Fatal("the session not on the screen")
	}
}

// The window stays while the session is not on the screen.
func TestSessionHandoverNotShown(t *testing.T) {
	seat := &fakeSessionSeat{sessions: map[uint32]dbus.ObjectPath{}, active: "/org/freedesktop/login1/session/c1", refuse: true}
	run := &handoverRun{}
	h := newHandover(seat, run, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := h.run(ctx, "anne", servedAccount{uid: 30000, gid: 30000}); err == nil {
		t.Fatal("passed without the session on the screen")
	}
	for _, step := range run.steps {
		if step == "stop osixia-atoll-start.service" {
			t.Fatal("the window stopped")
		}
	}
}

// A home not emptied opens no session, and the window is served again; an
// account outside those of the people neither.
func TestSessionHandoverRefused(t *testing.T) {
	seat := &fakeSessionSeat{sessions: map[uint32]dbus.ObjectPath{}}
	run := &handoverRun{}
	h := newHandover(seat, run, errors.New("vault"))
	h.started.Store(true)
	if err := h.run(context.Background(), "anne", servedAccount{uid: 30000, gid: 30000}); err == nil || h.started.Load() {
		t.Fatal("a session without its home emptied")
	}
	if err := h.run(context.Background(), "anne", servedAccount{uid: 1000, gid: 1000}); err == nil {
		t.Fatal("a session for an account of no person")
	}
	for _, step := range run.steps {
		if step != "fresh anne" {
			t.Fatalf("steps %v", run.steps)
		}
	}
}

// Once only, and only once the space is open, of a person bound.
func TestSessionHandoverOnce(t *testing.T) {
	seat := &fakeSessionSeat{sessions: map[uint32]dbus.ObjectPath{}}
	run := &handoverRun{}
	h := newHandover(seat, run, nil)
	open := false
	var account boundAccount
	h.ready, h.person, h.account = func() bool { return open }, func() string { return "anne" }, account.get
	h.welcomed = func() bool { return true }
	h.maybe(context.Background())
	open = true
	h.maybe(context.Background())
	if h.started.Load() {
		t.Fatal("started without the account bound")
	}
	account.set(servedAccount{uid: 30000, gid: 30000})
	h.maybe(context.Background())
	if !h.started.Load() {
		t.Fatal("not started")
	}
}

// On a new computer, the space in clear of the only person is open from the
// start: her session waits for the end of her first start (welcome, code or
// its refusal), then opens.
func TestSessionHandoverAfterFirstStart(t *testing.T) {
	seat := &fakeSessionSeat{sessions: map[uint32]dbus.ObjectPath{}}
	run := &handoverRun{}
	h := newHandover(seat, run, nil)
	welcomed := false
	var account boundAccount
	account.set(servedAccount{uid: 30000, gid: 30000})
	h.ready, h.person, h.account = func() bool { return true }, func() string { return "anne" }, account.get
	h.welcomed = func() bool { return welcomed }
	h.maybe(context.Background())
	if h.started.Load() {
		t.Fatal("session opened before the end of the first start")
	}
	welcomed = true
	h.maybe(context.Background())
	if !h.started.Load() {
		t.Fatal("not started at the end of the first start")
	}
}

// At a start again of the agent, the session open is found: its person
// chosen again, the window served nothing.
func TestSessionHandoverResume(t *testing.T) {
	seat := &fakeSessionSeat{sessions: map[uint32]dbus.ObjectPath{30001: "/org/freedesktop/login1/session/_33"}}
	h := &sessionHandover{seat: seat}
	people := &persons{f: personsFile{People: []*personEntry{{ID: "anne", UID: 30000}, {ID: "paul", UID: 30001}}}}
	chosen := ""
	if err := h.resume(context.Background(), people, func(id string) error { chosen = id; return nil }); err != nil || chosen != "paul" || !h.started.Load() {
		t.Fatalf("resume: %q %v", chosen, err)
	}
	h = &sessionHandover{seat: &fakeSessionSeat{sessions: map[uint32]dbus.ObjectPath{}}}
	if err := h.resume(context.Background(), people, func(string) error { t.Fatal("chosen"); return nil }); err != nil || h.started.Load() {
		t.Fatal("resumed without a session")
	}
}
