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

// failingApplier gives the USB to a VM that does not answer.
type failingApplier struct{ calls []step }

func (a *failingApplier) Apply(_ context.Context, f Function, to Holder) error {
	a.calls = append(a.calls, step{f, to})
	if f == USB && to == VM {
		return &Failing{errors.New("no answer")}
	}
	return nil
}

// A VM that does not answer keeps the USB it was confirmed or imposed to
// hold, never given back but as the session closes; a trial goes back.
func TestFailingVMKeepsItsFunction(t *testing.T) {
	ctx := context.Background()
	for name, imposed := range map[string]bool{"confirmed": false, "imposed": true} {
		t.Run(name, func(t *testing.T) {
			a := &failingApplier{}
			h, err := Open(filepath.Join(t.TempDir(), "holders.json"), Session, a, everything, nil)
			if err != nil {
				t.Fatal(err)
			}
			if imposed {
				h.Lock(USB, VM)
			} else {
				h.confirmed[USB] = VM
			}
			h.SetSession(ctx, true)
			h.Reconcile(ctx)
			if h.Holder(USB) != VM || !h.Kept(USB) || slices.Contains(a.calls, step{USB, Computer}) {
				t.Fatalf("holder %s, calls %v", h.Holder(USB), a.calls)
			}
			h.SetSession(ctx, false)
			if h.Holder(USB) != Computer || h.Kept(USB) || a.calls[len(a.calls)-1] != (step{USB, Computer}) {
				t.Fatalf("closed: holder %s, calls %v", h.Holder(USB), a.calls)
			}
		})
	}
	a := &failingApplier{}
	h, err := Open(filepath.Join(t.TempDir(), "holders.json"), Session, a, everything, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.SetSession(ctx, true)
	if err := h.Try(ctx, USB, VM); err == nil || err.Error() != "no answer" {
		t.Fatal(err)
	}
	if h.Holder(USB) != Computer || !slices.Equal(a.calls, []step{{USB, VM}, {USB, Computer}}) {
		t.Fatalf("trial: holder %s, calls %v", h.Holder(USB), a.calls)
	}
}
