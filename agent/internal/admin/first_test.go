package admin

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/contracts/orgfile"
)

// brokenSealer is a TPM that refuses to seal while fail is set.
type brokenSealer struct {
	recoverykey.Sealer
	fail bool
}

func (s *brokenSealer) Seal(data, auth []byte) (public, private []byte, err error) {
	if s.fail {
		return nil, nil, errors.New("TPM gone")
	}
	return append([]byte{1}, auth...), bytes.Clone(data), nil
}

// A computer an MDM manages, without a code, is open to nobody: nothing is
// chosen on it, and its first code opens it only once the MDM confirms it.
func TestFirstCodeWaitsForTheMDM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	sealer := &brokenSealer{fail: true}
	var managed, required, closed atomic.Bool
	open := func() *Admin {
		t.Helper()
		a, err := Open(path, sealer)
		if err != nil {
			t.Fatal(err)
		}
		a.ManagedWhen(managed.Load)
		a.RequireCode(required.Load)
		a.CloseWhen(closed.Load)
		return a
	}
	a := open()
	if !a.Allowed() {
		t.Fatal("not open without an MDM")
	}
	managed.Store(true)
	shut := func(when string) {
		t.Helper()
		if s := a.State(); s.Open || s.Protected || s.CodeRequired || !s.Awaiting {
			t.Fatalf("%s: %+v", when, s)
		}
		if err := a.Unlock(""); !errors.Is(err, ErrAwaiting) {
			t.Fatalf("%s: unlocked: %v", when, err)
		}
		if err := a.ChangeCode("", "a code chosen here", false); !errors.Is(err, ErrAwaiting) {
			t.Fatalf("%s: chosen: %v", when, err)
		}
		if a.RecoveryPublic() != nil || a.CodeID() != nil {
			t.Fatalf("%s: a code in force", when)
		}
	}
	shut("not drawn")
	required.Store(true)
	shut("a code required too")
	required.Store(false)

	mdmKey, mdmPrivate := testMDMKey(t)
	// The TPM does not answer: nothing drawn, no other protection taken.
	if drawn, err := a.PrepareFirst(mdmKey); drawn || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("without the TPM: %v %v", drawn, err)
	}
	shut("TPM gone")
	sealer.fail = false
	if drawn, err := a.PrepareFirst(mdmKey); !drawn || err != nil {
		t.Fatalf("drawn: %v %v", drawn, err)
	}
	shut("drawn")
	first, ok := a.Rotation()
	if !ok {
		t.Fatal("nothing to send")
	}
	code, err := orgfile.OpenAdministratorCode(mdmPrivate, first.ID, first.Sealed)
	if err != nil || len(code) != DrawnLength {
		t.Fatalf("for the MDM: %v", err)
	}
	if kept, err := os.ReadFile(path); err != nil || bytes.Contains(kept, code) {
		t.Fatalf("in clear on the disk: %v", err)
	}
	if err := a.Unlock(string(code)); !errors.Is(err, ErrAwaiting) {
		t.Fatalf("opens before the confirmation: %v", err)
	}

	// Kept across a restart, drawn again only for another key.
	a = open()
	if drawn, err := a.PrepareFirst(mdmKey); drawn || err != nil {
		t.Fatalf("drawn twice: %v %v", drawn, err)
	}
	if again, _ := a.Rotation(); !bytes.Equal(again.ID, first.ID) {
		t.Fatal("another first code")
	}
	shut("started again")
	otherKey, otherPrivate := testMDMKey(t)
	if drawn, err := a.PrepareFirst(otherKey); !drawn || err != nil {
		t.Fatalf("for another key: %v %v", drawn, err)
	}
	if done, err := a.ConfirmRotation(first.ID); done || err != nil {
		t.Fatalf("the one replaced confirmed: %v %v", done, err)
	}
	shut("for another key")
	second, _ := a.Rotation()
	if code, err = orgfile.OpenAdministratorCode(otherPrivate, second.ID, second.Sealed); err != nil {
		t.Fatal(err)
	}

	// Closed by the organisation, it is confirmed all the same: it helps a
	// person who forgot hers.
	closed.Store(true)
	if s := a.State(); s.Open || !s.Closed || s.Awaiting {
		t.Fatalf("closed: %+v", s)
	}
	if done, err := a.ConfirmRotation(second.ID); !done || err != nil {
		t.Fatalf("confirmed: %v %v", done, err)
	}
	a = open()
	if s := a.State(); s.Open || !s.Protected || !bytes.Equal(a.CodeID(), second.ID) || !bytes.Equal(a.RecoveryPublic(), second.Public) {
		t.Fatalf("in force: %+v", s)
	}
	closed.Store(false)
	if a.Allowed() {
		t.Fatal("open without the code")
	}
	if drawn, err := a.PrepareFirst(mdmKey); drawn || err != nil {
		t.Fatalf("a first code after the first: %v %v", drawn, err)
	}
}

// The code of a managed computer changes, never goes: nobody could then
// open its administration while the MDM does not answer.
func TestManagedCodeStays(t *testing.T) {
	a, err := Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCode("first code"); err != nil {
		t.Fatal(err)
	}
	a.ManagedWhen(func() bool { return true })
	if err := a.ChangeCode("first code", "", false); !errors.Is(err, ErrCodeRequired) || !a.State().Protected {
		t.Fatalf("removed: %v", err)
	}
	if err := a.ChangeCode("first code", "second code", false); err != nil {
		t.Fatal(err)
	}
}

// The initial code of an organization file is a code: no first one is drawn
// beside it, and one waiting gives way to it.
func TestFirstCodeAndInitialCode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	a.ManagedWhen(func() bool { return true })
	mdmKey, _ := testMDMKey(t)
	if drawn, err := a.PrepareFirst(mdmKey); !drawn || err != nil {
		t.Fatal(drawn, err)
	}
	const initial = "a code given by the file"
	print, err := orgfile.AdministratorCodePrint(initial)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetInitial(print); err != nil {
		t.Fatal(err)
	}
	if a, err = Open(path); err != nil {
		t.Fatal(err)
	}
	a.ManagedWhen(func() bool { return true })
	if _, waiting := a.Rotation(); waiting {
		t.Fatal("two codes")
	}
	if drawn, err := a.PrepareFirst(mdmKey); drawn || err != nil {
		t.Fatal(drawn, err)
	}
	if s := a.State(); s.Open || !s.Protected || s.Awaiting {
		t.Fatalf("%+v", s)
	}
	if err := a.Unlock(initial); err != nil || !a.Allowed() {
		t.Fatal(err)
	}
}
