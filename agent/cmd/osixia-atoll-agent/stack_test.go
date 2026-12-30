package main

import (
	"errors"
	"testing"

	"github.com/osixia/atoll/agent/internal/holders"
)

// A VM not ready in time gives its function back to the computer in an
// added session, never on our ISO.
func TestVMNotReady(t *testing.T) {
	late := errors.New("late")
	if err := (&stack{}).late(late); err != nil {
		t.Errorf("added session: %v", err)
	}
	var failing *holders.Failing
	if err := (&stack{iso: true}).late(late); !errors.As(err, &failing) || !errors.Is(err, late) {
		t.Errorf("our ISO: %v", err)
	}
}
