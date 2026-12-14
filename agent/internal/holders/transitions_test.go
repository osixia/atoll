package holders

import (
	"context"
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
