package main

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// offRecorder records what the end of a suspended lock does.
type offRecorder struct {
	mu        sync.Mutex
	steps     []string
	done      chan struct{}
	most, net time.Duration
	netFire   func()
}

func newOffRecorder(suspended bool) (*unattendedOff, *offRecorder) {
	r := &offRecorder{done: make(chan struct{}, 4)}
	step := func(s string) {
		r.mu.Lock()
		r.steps = append(r.steps, s)
		r.mu.Unlock()
	}
	o := &unattendedOff{
		suspended: func(context.Context) bool { step("asked"); return suspended },
		cut:       func(context.Context) error { step("cut"); return errors.New("one islet not cut") },
		times: func(_ context.Context, most time.Duration) (map[string]time.Duration, time.Duration) {
			t := 30 * time.Second
			if most > 0 {
				t = min(t, most)
			}
			r.most = most
			return map[string]time.Duration{"islet-00000001": t}, t
		},
		close:    func(context.Context, map[string]time.Duration) { step("close") },
		powerOff: func() error { step("off"); r.done <- struct{}{}; return nil },
		after: func(d time.Duration, f func()) stopper {
			r.mu.Lock()
			r.net, r.netFire = d, f
			r.mu.Unlock()
			return &fakeTimer{after: d, fire: f}
		},
	}
	return o, r
}

func (r *offRecorder) wait(t *testing.T) []string {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the end of the lock did not end")
	}
	// What follows the last step, if any, would come at once.
	time.Sleep(20 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.steps)
}

func TestUnattendedOff(t *testing.T) {
	ctx := context.Background()
	off := &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_OFF, Revision: 3}
	// Suspended: the islets cut, even partly, then the computer off.
	o, r := newOffRecorder(true)
	o.follow(ctx, off)
	if got := r.wait(t); !slices.Equal(got, []string{"asked", "cut", "off"}) {
		t.Fatalf("steps %v", got)
	}
	// Once per lock.
	o.follow(ctx, off)
	o.follow(ctx, &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_LOCKED, Revision: 4})
	time.Sleep(50 * time.Millisecond)
	if r.mu.Lock(); len(r.steps) != 3 {
		t.Fatalf("again: %v", r.steps)
	}
	r.mu.Unlock()
	// Not suspended: the islets closed, each cut at the end of its time,
	// then the computer off, the net armed past the longest time.
	o, r = newOffRecorder(false)
	o.follow(ctx, off)
	if got := r.wait(t); !slices.Equal(got, []string{"asked", "close", "off"}) {
		t.Fatalf("not suspended: %v", got)
	}
	if r.net != cutTime+offMargin {
		t.Fatalf("net %v", r.net)
	}
	// The net turns off a computer still on.
	r.netFire()
	if r.wait(t); len(r.steps) != 4 {
		t.Fatalf("net: %v", r.steps)
	}
	// At a critical battery: each islet given 2 minutes at most; one
	// turning off at a time.
	o, r = newOffRecorder(false)
	o.battery(ctx)
	o.battery(ctx)
	if got := r.wait(t); !slices.Equal(got, []string{"asked", "close", "off"}) || r.most != batteryCloseTime {
		t.Fatalf("battery: %v %v", got, r.most)
	}
}

// At the end of a suspended lock, every islet not off is cut by libvirt,
// never resumed; nothing before the turning off.
func TestCutAll(t *testing.T) {
	var mu sync.Mutex
	commands := map[string][]string{}
	states := map[string]string{"islet-00000001": "1", "islet-00000002": "3", "islet-00000003": "5"}
	m := &managedIslets{domain: func(_ context.Context, id, _ string) (func(context.Context, string) ([]byte, error), error) {
		return func(_ context.Context, command string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			commands[id] = append(commands[id], command)
			if command == "destroy" {
				states[id] = "5"
			}
			return []byte("state.state=" + states[id] + "\n"), nil
		}, nil
	}}
	for i, id := range []string{"islet-00000001", "islet-00000002", "islet-00000003"} {
		if err := m.register(id + "=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee" + string(rune('0'+i)) + "=p1"); err != nil {
			t.Fatal(err)
		}
		m.registered(id).ready.Store(true)
	}
	l := newStationLock(nil, nil, nil)
	timers := &fakeTimers{}
	l.after = timers.after
	ctx := context.Background()
	l.Lock()
	if err := m.cutAll(ctx, l); err != nil || len(commands) != 0 {
		t.Fatalf("cut while locked: %v %v", err, commands)
	}
	timers.fire()
	if err := m.cutAll(ctx, l); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string][]string{"islet-00000001": {"domstats", "destroy"}, "islet-00000002": {"domstats", "destroy"}, "islet-00000003": {"domstats"}} {
		if !slices.Equal(commands[id], want) {
			t.Fatalf("%s: %v, want %v", id, commands[id], want)
		}
	}
}

// The interface closing an islet at the end of a suspended lock cuts it;
// otherwise, as before.
func TestClosingAction(t *testing.T) {
	yes, no := func() bool { return true }, func() bool { return false }
	shutdown, kill := agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN, agentv1.Action_ACTION_MANAGED_ISLET_KILL
	for _, c := range []struct {
		action    agentv1.Action
		phase     agentv1.StationLock_Phase
		suspended func() bool
		want      agentv1.Action
		cut       bool
	}{
		{shutdown, agentv1.StationLock_PHASE_OFF, yes, kill, true},
		{kill, agentv1.StationLock_PHASE_OFF, yes, kill, true},
		{shutdown, agentv1.StationLock_PHASE_OFF, no, shutdown, false},
		{shutdown, agentv1.StationLock_PHASE_UNSPECIFIED, yes, shutdown, false},
		{agentv1.Action_ACTION_MANAGED_ISLET_START, agentv1.StationLock_PHASE_OFF, yes, agentv1.Action_ACTION_MANAGED_ISLET_START, false},
	} {
		if got, cut := closingAction(c.action, c.phase, c.suspended); got != c.want || cut != c.cut {
			t.Errorf("%s in %s: %s %v", c.action, c.phase, got, cut)
		}
	}
}

// Without the option and not told suspended, the turning off asks nothing
// of the vault.
func TestSuspendedNowWithoutTheOption(t *testing.T) {
	v, _ := createdVault(t)
	l := withSuspension(v)
	if v.suspendedNow(context.Background()) || len(l.ops) != 0 {
		t.Fatalf("asked: %v", l.ops)
	}
	v.suspendOn = true
	v.Suspend(context.Background())
	if !v.suspendedNow(context.Background()) {
		t.Fatal("suspended not told")
	}
}

// The session of the person ended on our ISO: the islets closed each in
// its own time, then the computer restarts, never turned off; nothing when
// it is already stopping.
func TestUnattendedOffSessionEnded(t *testing.T) {
	ctx := context.Background()
	o, r := newOffRecorder(false)
	o.reboot = func() error {
		r.mu.Lock()
		r.steps = append(r.steps, "restart")
		r.mu.Unlock()
		r.done <- struct{}{}
		return nil
	}
	o.sessionEnded(ctx)
	if got := r.wait(t); !slices.Equal(got, []string{"asked", "close", "restart"}) || r.most != 0 {
		t.Fatalf("steps %v, most %v", got, r.most)
	}
	o, r = newOffRecorder(false)
	o.stopping = func() bool { return true }
	o.sessionEnded(ctx)
	time.Sleep(20 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.steps) != 0 {
		t.Fatalf("steps %v while stopping", r.steps)
	}
}
