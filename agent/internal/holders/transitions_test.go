package holders

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestNewPolicyInvalidatesTrial(t *testing.T) {
	h, _, _ := open(t, Session, map[Function]Holder{USB: VM})
	ctx := context.Background()
	h.SetSession(ctx, true)
	if err := h.Try(ctx, USB, Computer); err != nil {
		t.Fatal(err)
	}
	h.Lock(USB, VM)
	h.Reconcile(ctx)
	if h.Holder(USB) != VM {
		t.Fatal("policy not applied")
	}
	if err := h.Confirm(USB); err == nil {
		t.Fatal("obsolete trial confirmed")
	}
}
func TestConfirmationEnforcesItsOwnDeadline(t *testing.T) {
	h, _, now := open(t, Session, map[Function]Holder{USB: VM})
	ctx := context.Background()
	h.SetSession(ctx, true)
	if err := h.Try(ctx, USB, Computer); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(TrialDuration + time.Second)
	if err := h.Confirm(USB); err == nil {
		t.Fatal("expired trial confirmed")
	}
	if h.Holder(USB) != VM {
		t.Fatal("expired change not reverted")
	}
}

type transitionApply func(context.Context, Function, Holder) error

func (f transitionApply) Apply(ctx context.Context, fn Function, to Holder) error {
	return f(ctx, fn, to)
}
func TestPolicyChangedWhileApplyingIsEnforced(t *testing.T) {
	h, _, _ := open(t, Session, map[Function]Holder{USB: VM})
	ctx := context.Background()
	h.SetSession(ctx, true)
	h.apply = transitionApply(func(_ context.Context, f Function, to Holder) error {
		if to == Computer {
			h.Lock(f, VM)
		}
		return nil
	})
	if err := h.Try(ctx, USB, Computer); err == nil {
		t.Fatal("late policy ignored")
	}
	if h.Holder(USB) != VM {
		t.Fatal("late policy not restored")
	}
}
func TestRemainingStepsRecheckPolicy(t *testing.T) {
	h, _, _ := open(t, Session, nil)
	ctx := context.Background()
	h.SetSession(ctx, true)
	apply, err := h.StartGroup(DevicesGroup, VM)
	if err != nil {
		t.Fatal(err)
	}
	if err := apply(ctx); err != nil {
		t.Fatal(err)
	}
	h.Lock(Bluetooth, Computer)
	if err := h.Confirm(USB); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Second); ; {
		pending := false
		for _, s := range h.States() {
			pending = pending || s.Pending
		}
		if !pending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("chain did not finish")
		}
		time.Sleep(time.Millisecond)
	}
	if h.Holder(Bluetooth) != Computer {
		t.Fatal("remaining step violated new policy")
	}
}

// failingApplier gives failing to a VM that does not answer.
type failingApplier struct {
	failing Function
	calls   []step
}

func (a *failingApplier) Apply(_ context.Context, f Function, to Holder) error {
	a.calls = append(a.calls, step{f, to})
	if f == a.failing && to == VM {
		return &Failing{errors.New("no answer")}
	}
	return nil
}

// A VM that does not answer keeps the function it was confirmed or imposed
// to hold, never given back but as the session closes; a trial goes back.
func TestFailingVMKeepsItsFunction(t *testing.T) {
	ctx := context.Background()
	open := func(t *testing.T, a Applier) *Holders {
		h, err := Open(filepath.Join(t.TempDir(), "holders.json"), Session, a, everything, nil)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	for _, f := range Functions {
		for name, imposed := range map[string]bool{"confirmed": false, "imposed": true} {
			t.Run(string(f)+" "+name, func(t *testing.T) {
				a := &failingApplier{failing: f}
				h := open(t, a)
				for _, g := range append(slices.Clone(needs[f]), f) {
					if imposed {
						h.Lock(g, VM)
					} else {
						h.confirmed[g] = VM
					}
				}
				h.SetSession(ctx, true)
				h.Reconcile(ctx)
				if h.Holder(f) != VM || !h.Kept(f) || slices.Contains(a.calls, step{f, Computer}) {
					t.Fatalf("holder %s, calls %v", h.Holder(f), a.calls)
				}
				h.SetSession(ctx, false)
				if h.Holder(f) != Computer || h.Kept(f) || !slices.Contains(a.calls, step{f, Computer}) {
					t.Fatalf("closed: holder %s, calls %v", h.Holder(f), a.calls)
				}
			})
		}
		t.Run(string(f)+" trial", func(t *testing.T) {
			a := &failingApplier{failing: f}
			h := open(t, a)
			for _, g := range needs[f] {
				h.confirmed[g] = VM
			}
			h.SetSession(ctx, true)
			if err := h.Try(ctx, f, VM); err == nil || err.Error() != "no answer" {
				t.Fatal(err)
			}
			if n := len(a.calls); h.Holder(f) != Computer || n < 2 || !slices.Equal(a.calls[n-2:], []step{{f, VM}, {f, Computer}}) {
				t.Fatalf("holder %s, calls %v", h.Holder(f), a.calls)
			}
		})
	}
}
