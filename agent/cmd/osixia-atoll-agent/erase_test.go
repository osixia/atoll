package main

import (
	"context"
	"errors"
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
	prepared, turnedOff, otherAction int
}

func newEraseBench(t *testing.T, iso bool) (*eraseBench, *admin.Admin) {
	t.Helper()
	a, err := admin.Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	b := &eraseBench{encrypted: true}
	b.computerErase = newComputerErase(iso, a, func() bool { return b.closed }, func() bool { return b.onBattery }, func() {})
	b.computerErase.encrypted = func() (bool, error) { return b.encrypted, nil }
	b.prepare = func(context.Context) error { b.prepared++; return b.prepareErr }
	off := func() { b.turnedOff++ }
	b.turnOff.Store(&off)
	b.call = withAdmin(withComputerErase(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_SNAPSHOT {
			b.otherAction++
		}
		return &agentv1.Response{}
	}, b.computerErase), a)
	return b, a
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
	o.erase(context.Background())
	if got := r.wait(t); !slices.Equal(got, []string{"cut every", "off"}) {
		t.Fatalf("%v", got)
	}
}
