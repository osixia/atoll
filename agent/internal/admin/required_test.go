package admin

import (
	"path/filepath"
	"sync/atomic"
	"testing"
)

// A computer whose organization requires a code (Diffusion Restreinte) is
// not open to all without one: closed, the code required, until a code is
// set, which then cannot be removed; lifted, the requirement leaves the
// computer as any. Turned on while the mode is open by the code, nothing
// closes: the code is there.
func TestRequiredCode(t *testing.T) {
	a, err := Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	var required atomic.Bool
	a.RequireCode(required.Load)
	if s := a.State(); !s.Open || s.CodeRequired || !a.Allowed() {
		t.Fatalf("not required: %+v", s)
	}
	required.Store(true)
	if s := a.State(); s.Open || !s.CodeRequired || s.Protected || a.Allowed() {
		t.Fatalf("required without code: %+v", s)
	}
	// Unlocking without a code opens nothing.
	if err := a.Unlock(""); err != nil || a.Allowed() {
		t.Fatalf("unlock without code: %v, %v", err, a.Allowed())
	}
	// Setting the first code stays possible, and opens the mode.
	if err := a.SetCode("une phrase assez longue"); err != nil {
		t.Fatal(err)
	}
	if s := a.State(); !s.Open || !s.Protected || s.CodeRequired {
		t.Fatalf("code set: %+v", s)
	}
	if err := a.ChangeCode("une phrase assez longue", "", false); err != ErrCodeRequired {
		t.Fatalf("removal: %v", err)
	}
	if !a.State().Protected {
		t.Fatal("code removed")
	}
	if err := a.ChangeCode("une phrase assez longue", "une autre phrase longue", false); err != nil {
		t.Fatalf("change: %v", err)
	}
	// Lifted, the code can go, and the computer is open to all again.
	required.Store(false)
	if err := a.ChangeCode("", "", false); err != nil {
		t.Fatalf("removal once lifted: %v", err)
	}
	if s := a.State(); !s.Open || s.Protected || s.CodeRequired {
		t.Fatalf("lifted: %+v", s)
	}
}
