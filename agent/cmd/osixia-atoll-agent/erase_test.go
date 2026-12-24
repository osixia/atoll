package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type eraseBench struct {
	*computerErase
	call                             func(context.Context, *agentv1.Request) *agentv1.Response
	encrypted, onBattery, closed     bool
	prepareErr                       error
	plan                             string
	prepared, turnedOff, otherAction int
	restarted                        bool
}

func newEraseBench(t *testing.T, iso bool) (*eraseBench, *admin.Admin) {
	t.Helper()
	a, err := admin.Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	b := &eraseBench{encrypted: true, plan: filepath.Join(t.TempDir(), "plan.json")}
	b.computerErase = newComputerErase(iso, a, func() bool { return b.closed }, func() bool { return b.onBattery }, func() {})
	b.computerErase.encrypted = func() (bool, error) { return b.encrypted, nil }
	b.prepare = func(context.Context) error {
		b.prepared++
		if b.prepareErr == nil {
			b.write(t)
		}
		return b.prepareErr
	}
	b.rest = func(context.Context) {}
	b.planned = func() (bool, error) { return planAt(b.plan) }
	off := func(restart bool) { b.turnedOff++; b.restarted = restart }
	b.turnOff.Store(&off)
	b.call = withAdmin(withComputerErase(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_SNAPSHOT {
			b.otherAction++
		}
		return &agentv1.Response{}
	}, b.computerErase), a)
	return b, a
}

// write leaves a plan, as the service does.
func (b *eraseBench) write(t *testing.T) {
	if err := os.WriteFile(b.plan, []byte("{}"), 0o600); err != nil {
		t.Error(err)
	}
}

// settled waits for the erasing asked, or found, to be decided.
func (b *eraseBench) settled(t *testing.T) {
	t.Helper()
	for range 500 {
		b.mu.Lock()
		busy := b.busy
		b.mu.Unlock()
		if !busy {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("never decided")
}

func (b *eraseBench) erase(code string) *agentv1.Response {
	return b.call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_ERASE_COMPUTER, AdminCode: code})
}

// With a code, the erasing needs the mode open and the code again.
func TestEraseNeedsTheModeAndItsCode(t *testing.T) {
	const code = "une phrase assez longue"
	b, a := newEraseBench(t, true)
	if err := a.SetCode(code); err != nil {
		t.Fatal(err)
	}
	a.Lock()
	if r := b.erase(code); r.Error != errReserved.Error() || b.prepared != 0 {
		t.Fatalf("mode closed: %q", r.Error)
	}
	if err := a.Unlock(code); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{"", "une autre phrase longue"} {
		if r := b.erase(wrong); r.Error == "" || r.ComputerErase.UnderWay {
			t.Fatalf("code %q taken", wrong)
		}
		if a.State().RetryAfter.After(time.Now()) {
			break
		}
	}
	if b.prepared != 0 || b.turnedOff != 0 {
		t.Fatal("started without the code")
	}
	b, a = newEraseBench(t, true)
	if err := a.SetCode(code); err != nil {
		t.Fatal(err)
	}
	if r := b.erase(code); r.Error != "" || !r.ComputerErase.UnderWay || b.prepared != 1 || b.turnedOff != 1 || b.otherAction != 0 {
		t.Fatalf("with the code: %v, %+v", r, b)
	}
	if r := b.erase(code); r.Error != errEraseUnder.Error() || b.prepared != 1 {
		t.Fatalf("started twice: %q", r.Error)
	}
}

func TestEraseRefused(t *testing.T) {
	for name, c := range map[string]struct {
		iso  bool
		with func(*eraseBench, *admin.Admin)
		want error
	}{
		"added session":        {false, func(*eraseBench, *admin.Admin) {}, errEraseAbsent},
		"no space open":        {true, func(b *eraseBench, _ *admin.Admin) { b.closed = true }, errVaultLocked},
		"long, on battery":     {true, func(b *eraseBench, _ *admin.Admin) { b.encrypted, b.onBattery = false, true }, errEraseBattery},
		"code required, unset": {true, func(_ *eraseBench, a *admin.Admin) { a.RequireCode(func() bool { return true }) }, errCodeRequired},
		"not prepared":         {true, func(b *eraseBench, _ *admin.Admin) { b.prepareErr = errors.New("exit status 1") }, errEraseFailed},
	} {
		b, a := newEraseBench(t, c.iso)
		c.with(b, a)
		if r := b.erase(""); r.Error != c.want.Error() || b.turnedOff != 0 || r.ComputerErase.GetUnderWay() {
			t.Errorf("%s: %q", name, r.Error)
		}
		if (b.call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}).ComputerErase != nil) != c.iso {
			t.Errorf("%s: state shown", name)
		}
	}
}

// Without a code, the person is the administrator; encrypted, the battery
// is enough for some seconds.
func TestEraseWithoutCode(t *testing.T) {
	b, _ := newEraseBench(t, true)
	b.onBattery = true
	if r := b.erase(""); r.Error != "" || b.turnedOff != 1 || r.ComputerErase.WholeDisk {
		t.Fatalf("%v", r)
	}
}

// The erasing cuts the islets at once, without asking them.
func TestTurnOffToErase(t *testing.T) {
	o, r := newOffRecorder(false)
	o.cutEvery = func(context.Context) error {
		r.mu.Lock()
		r.steps = append(r.steps, "cut every")
		r.mu.Unlock()
		return errors.New("one islet not cut")
	}
	o.erase(context.Background(), false)
	if got := r.wait(t); !slices.Equal(got, []string{"cut every", "off"}) {
		t.Fatalf("%v", got)
	}
	o, r = newOffRecorder(false)
	o.cutEvery = func(context.Context) error { return nil }
	o.reboot = func() error {
		r.mu.Lock()
		r.steps = append(r.steps, "restart")
		r.mu.Unlock()
		r.done <- struct{}{}
		return nil
	}
	o.erase(context.Background(), true)
	if got := r.wait(t); !slices.Equal(got, []string{"restart"}) {
		t.Fatalf("restart: %v", got)
	}
}

// Whatever the service says, only the plan tells whether the erasing has
// begun: nothing is said not erased with a plan left, and nothing begun
// without one.
func TestEraseTellsByThePlan(t *testing.T) {
	bad := errors.New("exit status 1")
	for name, c := range map[string]struct {
		// Each start of the service: whether a plan is there after it, and
		// what it says.
		plans    []bool
		says     []error
		look     error
		want     error
		off      int
		restart  bool
		prepared int
	}{
		"stopped before the plan":           {[]bool{false}, []error{bad}, nil, errEraseFailed, 0, false, 1},
		"stopped after it":                  {[]bool{true, true}, []error{bad, nil}, nil, nil, 1, false, 2},
		"never started, planned":            {[]bool{true, true}, []error{bad, bad}, nil, nil, 1, true, 2},
		"the plan taken back by the second": {[]bool{true, false}, []error{bad, bad}, nil, errEraseFailed, 0, false, 2},
		"done without a plan":               {[]bool{false}, []error{nil}, nil, errEraseFailed, 0, false, 1},
		"failed, plan not seen":             {[]bool{false}, []error{bad}, bad, errEraseUnknown, 0, false, 1},
		"done, plan not seen":               {[]bool{true}, []error{nil}, bad, nil, 1, false, 1},
	} {
		b, _ := newEraseBench(t, true)
		b.prepare = func(context.Context) error {
			_ = os.Remove(b.plan)
			if c.plans[b.prepared] {
				b.write(t)
			}
			b.prepared++
			return c.says[b.prepared-1]
		}
		if c.look != nil {
			b.planned = func() (bool, error) { return false, c.look }
		}
		want := ""
		if c.want != nil {
			want = c.want.Error()
		}
		if r := b.erase(""); r.Error != want || r.ComputerErase.UnderWay != (c.want == nil) || b.turnedOff != c.off || b.restarted != c.restart || b.prepared != c.prepared {
			t.Errorf("%s: %q, %+v", name, r.Error, b)
		}
	}
}

// Seen once, the plan is there, even when it can no longer be looked for.
func TestErasePlanSeenOnce(t *testing.T) {
	b, _ := newEraseBench(t, true)
	b.prepareErr = errors.New("exit status 1")
	b.write(t)
	looks := 0
	b.planned = func() (bool, error) {
		if looks++; looks > 1 {
			return false, errors.New("input/output error")
		}
		return planAt(b.plan)
	}
	if r := b.erase(""); r.Error != "" || !r.ComputerErase.UnderWay || !b.restarted {
		t.Fatalf("%q, %+v", r.Error, b)
	}
}

// The answer does not wait for ever; what it left unknown is decided all the
// same once the service ends, and can be asked again when nothing began.
func TestEraseAnsweredBeforeItsPlan(t *testing.T) {
	for name, planned := range map[string]bool{"planned": true, "not planned": false} {
		b, _ := newEraseBench(t, true)
		b.wait = 10 * time.Millisecond
		end := make(chan struct{})
		b.prepare = func(ctx context.Context) error {
			<-end
			if !planned {
				return errors.New("exit status 1")
			}
			b.write(t)
			return ctx.Err()
		}
		// Given up by the interface, it goes on.
		ctx, cancel := context.WithCancel(context.Background())
		r := b.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ERASE_COMPUTER})
		cancel()
		if r.Error != errEraseUnknown.Error() || r.ComputerErase.UnderWay {
			t.Fatalf("%s: %q", name, r.Error)
		}
		close(end)
		b.settled(t)
		if b.state().UnderWay != planned || (b.turnedOff == 1) != planned {
			t.Errorf("%s: under way %v", name, !planned)
		}
		again := errEraseFailed
		if planned {
			again = errEraseUnder
		}
		if r := b.erase(""); r.Error != again.Error() {
			t.Errorf("%s, again: %q", name, r.Error)
		}
	}
}

// While the plan is made, the agent answers everything, and no second
// erasing starts.
func TestEraseLeavesTheAgentAnswering(t *testing.T) {
	b, _ := newEraseBench(t, true)
	at, end := make(chan struct{}), make(chan struct{})
	b.prepare = func(context.Context) error {
		b.prepared++
		close(at)
		<-end
		b.write(t)
		return nil
	}
	first := make(chan *agentv1.Response)
	go func() { first <- b.erase("") }()
	<-at
	answered := make(chan *agentv1.Response, 1)
	go func() {
		answered <- b.call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
		answered <- b.erase("")
	}()
	for _, want := range []string{"", errEraseUnknown.Error()} {
		select {
		case r := <-answered:
			if r.Error != want || r.ComputerErase.UnderWay {
				t.Errorf("%q, %v", r.Error, r.ComputerErase)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the agent no longer answers")
		}
	}
	close(end)
	if r := <-first; r.Error != "" || !r.ComputerErase.UnderWay || b.prepared != 1 || b.turnedOff != 1 {
		t.Fatalf("%q, %+v", r.Error, b)
	}
}

// Started again, the agent goes on with the erasing asked of the one before
// it, planned or about to be, and starts none by itself.
func TestEraseTakenUpByTheNextAgent(t *testing.T) {
	for name, c := range map[string]struct {
		iso, plan, making, off bool
	}{
		"nothing asked":    {iso: true},
		"planned":          {iso: true, plan: true, off: true},
		"plan being made":  {iso: true, making: true, off: true},
		"an added session": {plan: true},
	} {
		b, _ := newEraseBench(t, c.iso)
		if c.plan {
			b.write(t)
		}
		b.rest = func(context.Context) {
			if c.making {
				b.write(t)
			}
		}
		b.takeUp(context.Background())
		b.settled(t)
		under := b.state().GetUnderWay()
		if under != c.off || (b.turnedOff == 1) != c.off || (b.prepared == 1) != c.off {
			t.Errorf("%s: under way %v, %+v", name, under, b)
		}
	}
	// Not seen: nothing starts, and it can be asked.
	b, _ := newEraseBench(t, true)
	seen := b.planned
	b.planned = func() (bool, error) { return false, errors.New("x") }
	b.takeUp(context.Background())
	b.settled(t)
	if b.prepared != 0 || b.turnedOff != 0 {
		t.Fatalf("%+v", b)
	}
	b.planned = seen
	if r := b.erase(""); r.Error != "" || b.turnedOff != 1 {
		t.Fatalf("%q", r.Error)
	}
}

// Any plan counts, even one that says nothing: the next start does not open
// data with it.
func TestPlanAt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "plan.json")
	if there, err := planAt(path); there || err != nil {
		t.Fatalf("%v, %v", there, err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if there, err := planAt(path); !there || err != nil {
		t.Fatalf("%v, %v", there, err)
	}
	if there, err := planAt(filepath.Join(path, "x")); there || err == nil {
		t.Fatalf("%v, %v", there, err)
	}
}
