package btvm

import "testing"

// Forbidden by the policy, the Bluetooth is off and does not turn on; the
// choice of the person comes back once allowed.
func TestForbiddenBluetooth(t *testing.T) {
	m := &Manager{}
	if err := m.SetEnabled(true); err != nil {
		t.Fatal(err)
	}
	m.SetForbidden(true)
	if s := m.State(); s.Enabled || !s.Forbidden {
		t.Fatalf("forbidden: %+v", s)
	}
	if m.SetEnabled(true) != ErrForbidden {
		t.Fatal("turned on while forbidden")
	}
	m.SetForbidden(false)
	if s := m.State(); !s.Enabled || s.Forbidden {
		t.Fatalf("allowed again: %+v", s)
	}
}
