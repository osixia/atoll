package main

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// offRecorder records what the end of a suspended lock does.
type offRecorder struct {
	mu        sync.Mutex
	steps     []string
	done      chan struct{}
	most, net time.Duration
	netFire   func()
	// refused is what logind answers.
	refused error
}

func newOffRecorder(suspended bool) (*unattendedOff, *offRecorder) {
	r := &offRecorder{done: make(chan struct{}, 4)}
	step := func(s string) {
		r.mu.Lock()
		r.steps = append(r.steps, s)
		r.mu.Unlock()
	}
	o := &unattendedOff{
		now:       func() time.Time { return time.Unix(100, 0) },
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
		close:    func(context.Context, map[string]time.Duration, func(time.Duration) time.Time) { step("close") },
		powerOff: func() error { step("off"); r.done <- struct{}{}; return r.refused },
		force:    func(bool) error { step("force"); r.done <- struct{}{}; return nil },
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
	if r.net != 30*time.Second+offMargin {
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

func TestBatteryTakesOverShutdown(t *testing.T) {
	for _, restart := range []bool{false, true} {
		o, r := newOffRecorder(false)
		ctx := context.Background()
		const windows = 5 * time.Minute
		o.times = func(context.Context, time.Duration) (map[string]time.Duration, time.Duration) {
			return map[string]time.Duration{"islet-00000001": windows}, windows
		}
		o.reboot = func() error { t.Error("restarted despite emergency"); r.done <- struct{}{}; return nil }
		start := o.now()
		now := start
		o.now = func() time.Time { return now }
		o.close = func(_ context.Context, _ map[string]time.Duration, deadline func(time.Duration) time.Time) {
			if deadline(windows) != start.Add(windows) || r.net != windows+offMargin {
				t.Error("initial close deadline")
			}
			now = now.Add(time.Minute)
			o.battery(ctx)
			o.battery(ctx)
			if deadline(windows) != start.Add(batteryCloseTime) || deadline(30*time.Second) != start.Add(30*time.Second) {
				t.Error("emergency changed the start or extended a short deadline")
			}
			if r.net != batteryCloseTime+offMargin-time.Minute {
				t.Errorf("remaining net %v", r.net)
			}
		}
		if restart {
			o.sessionEnded(ctx)
		} else {
			o.follow(ctx, &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_OFF, Revision: 3})
		}
		if got := r.wait(t); !slices.Equal(got, []string{"asked", "off"}) {
			t.Fatalf("shutdown %v", got)
		}
		r.netFire()
		if got := r.wait(t); !slices.Equal(got, []string{"asked", "off", "force"}) {
			t.Fatalf("fallback %v", got)
		}
	}
}

// Whatever refuses it, the computer is turned off (ARCHITECTURE.md 11.1.2,
// « Filet »): logind refusing, systemd is asked at once; logind having
// accepted and the computer still on, systemd again and again.
func TestUnattendedOffInsists(t *testing.T) {
	ctx := context.Background()
	off := &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_OFF, Revision: 3}
	o, r := newOffRecorder(true)
	r.refused = errors.New("refused")
	o.follow(ctx, off)
	r.wait(t)
	if got := r.wait(t); !slices.Equal(got, []string{"asked", "cut", "off", "force"}) {
		t.Fatalf("logind refusing: %v", got)
	}

	o, r = newOffRecorder(true)
	o.follow(ctx, off)
	r.wait(t)
	want := []string{"asked", "cut", "off"}
	for range 3 {
		r.netFire()
		want = append(want, "force")
		if got := r.wait(t); !slices.Equal(got, want) || r.net != offRetry {
			t.Fatalf("still on: %v, again in %v", got, r.net)
		}
	}
	// systemd refusing in its turn, logind is asked again.
	o.force = func(bool) error { return errors.New("refused") }
	r.netFire()
	if got := r.wait(t); !slices.Equal(got, append(want, "off")) || r.net != offRetry {
		t.Fatalf("systemd refusing: %v", got)
	}
}

// The closing never ending (libvirt stuck), the net asks logind, then
// systemd.
func TestUnattendedOffStuck(t *testing.T) {
	o, r := newOffRecorder(true)
	stuck, release := make(chan struct{}), make(chan struct{})
	o.cut = func(context.Context) error { close(stuck); <-release; return nil }
	o.follow(context.Background(), &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_OFF, Revision: 3})
	<-stuck
	r.netFire()
	r.wait(t)
	r.netFire()
	if got := r.wait(t); !slices.Equal(got, []string{"asked", "off", "force"}) {
		t.Fatalf("stuck: %v", got)
	}
	close(release)
	r.wait(t)
}

// What logind and systemd are asked; a turning off logind already leads is
// no refusal.
func TestTurnOffCalls(t *testing.T) {
	type call struct {
		dest, method string
		args         []any
	}
	var got call
	var answer error
	record := func(_ context.Context, dest string, _ dbus.ObjectPath, method string, args ...any) error {
		got = call{dest, method, args}
		return answer
	}
	ctx := context.Background()
	for restart, want := range map[bool][2]string{false: {"PowerOff", "poweroff.target"}, true: {"Reboot", "reboot.target"}} {
		if err := askLogind(ctx, record, restart); err != nil {
			t.Fatal(err)
		}
		if got.dest != "org.freedesktop.login1" || got.method != "org.freedesktop.login1.Manager."+want[0] || !slices.Equal(got.args, []any{false}) {
			t.Errorf("logind: %+v", got)
		}
		if err := askSystemd(ctx, record, restart); err != nil {
			t.Fatal(err)
		}
		if got.dest != "org.freedesktop.systemd1" || got.method != "org.freedesktop.systemd1.Manager.StartUnit" || !slices.Equal(got.args, []any{want[1], "replace-irreversibly"}) {
			t.Errorf("systemd: %+v", got)
		}
	}
	answer = dbus.Error{Name: "org.freedesktop.login1.OperationInProgress"}
	if err := askLogind(ctx, record, false); err != nil {
		t.Errorf("under way: %v", err)
	}
	answer = dbus.Error{Name: "org.freedesktop.login1.BlockedByInhibitorLock"}
	if err := askLogind(ctx, record, false); err == nil {
		t.Error("a refusal not told")
	}
}

func TestBatteryDuringStateRead(t *testing.T) {
	o, r := newOffRecorder(false)
	ctx := context.Background()
	o.times = func(context.Context, time.Duration) (map[string]time.Duration, time.Duration) {
		o.battery(ctx)
		return nil, 0
	}
	o.sessionEnded(ctx)
	if got := r.wait(t); !slices.Equal(got, []string{"asked", "close", "off"}) || r.net != offMargin {
		t.Fatalf("no open islet: %v, %v", got, r.net)
	}
}

func TestBatteryKeepsEarlierNet(t *testing.T) {
	o, r := newOffRecorder(false)
	g, timers, _ := testGuard(t)
	ctx := context.Background()
	o.now = g.now
	o.onNet = g.setForcedAt
	g.shutdown = func() { o.battery(ctx) }
	o.close = func(_ context.Context, _ map[string]time.Duration, _ func(time.Duration) time.Time) {
		g.Update(onBattery(3))
		(*timers)[0].fire()
	}
	o.follow(ctx, &agentv1.StationLock{Phase: agentv1.StationLock_PHASE_OFF, Revision: 3})
	r.wait(t)
	if r.net != 30*time.Second+offMargin || g.State().ForcedAt != g.now().Add(r.net).UnixMilli() {
		t.Fatalf("net %v, battery %v", r.net, g.State())
	}
}
