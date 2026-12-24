package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	mdmexchangev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmexchange/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/orgfile"
)

// An enrolled computer without an administrator code (ARCHITECTURE.md 12.10,
// « Rotation du code sur un poste géré »): every reserved function refused,
// whatever its MDM does not say, until it confirms the first code, given at
// each exchange. The person at work meanwhile keeps her space.
func TestFirstCodeOfAnEnrolledComputer(t *testing.T) {
	x := exchanging(t)
	var a *admin.Admin
	var call func(context.Context, *agentv1.Request) *agentv1.Response
	start := func() {
		x.restart()
		a = x.client.code.administrator
		a.ManagedWhen(x.policies.Managed)
		// Someone who never owed a code, at work and not noted as let in.
		x.current = "paul"
		x.admitted.protected = func() bool { return a.State().Protected }
		x.client.code.beforeFirst = x.admitted.keepOpen
		call = withAdmin(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, a)
	}
	start()
	refused := func(when string) {
		t.Helper()
		r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER})
		if r.Error != admin.ErrAwaiting.Error() || !r.Admin.Awaiting || r.Admin.Open || r.Admin.Protected {
			t.Fatalf("%s: %q %v", when, r.Error, r.Admin)
		}
		if err := x.client.code.setCode("", "a code chosen here"); !errors.Is(err, admin.ErrAwaiting) {
			t.Fatalf("%s: chosen: %v", when, err)
		}
		if x.admitted.Required() {
			t.Fatalf("%s: the space closes", when)
		}
	}
	refused("enrolled")

	x.mdm.fail = errMDMUnreachable
	x.sync(errMDMUnreachable)
	refused("MDM not reached")
	x.mdm.fail = nil
	x.sync(nil)
	first := x.mdm.got[0].AdministratorCode
	if first == nil || x.mdm.state.Protections.AdministratorCode {
		t.Fatalf("given: %v, state %v", first, x.mdm.state.Protections)
	}
	refused("not confirmed")
	start()
	refused("started again")

	confirm := func(e *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
		if e.AdministratorCode != nil {
			a.AdministratorCode = &mdmreportv1.AdministratorCodeReceived{Id: e.AdministratorCode.Id}
		}
	}
	x.mdm.answer, x.mdm.lost = confirm, errMDMUnreachable
	x.sync(errMDMUnreachable)
	refused("the answer lost")
	x.mdm.lost, x.mdm.got = nil, nil

	// Not let in for good, the disk refusing: the code waits still.
	path := x.admitted.path
	file := filepath.Join(x.agentDir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	x.admitted.path = filepath.Join(file, "admissions.json")
	x.sync(nil)
	refused("the admission not written")
	x.admitted.path = path

	x.sync(nil)
	if last := x.mdm.got[len(x.mdm.got)-1].AdministratorCode; !bytes.Equal(last.GetId(), first.Id) || !bytes.Equal(last.GetSealed(), first.Sealed) {
		t.Fatal("another code given")
	}
	if s := a.State(); !s.Protected || s.Open || s.Awaiting || !bytes.Equal(a.CodeID(), first.Id) {
		t.Fatalf("confirmed: %+v", s)
	}
	if x.admitted.Required() {
		t.Fatal("the space of the person at work closed")
	}
	x.current = "anne"
	if !x.admitted.Required() {
		t.Fatal("anyone else starts without a code")
	}
	start()
	if x.admitted.Required() || x.client.code.codeToSend() != nil {
		t.Fatal("not kept")
	}
	if r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_COMPUTER}); r.Error != errReserved.Error() {
		t.Fatalf("reserved: %q", r.Error)
	}
}

// Who still owes a code is not let in by the first administrator code.
func TestFirstCodeLetsNobodyIn(t *testing.T) {
	const lucie = "lucie"
	a, err := openAdmissions(filepath.Join(t.TempDir(), "admissions.json"), func() string { return lucie }, func() bool { return false }, func(string) error { return errAdmissionWrong })
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetActivationPrint(lucie, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if err := a.keepOpen(); err != nil || a.isAdmitted(lucie) || !a.awaitsCode(lucie) {
		t.Fatalf("let in: %v", err)
	}
}

// Cut around each count of the TPM while the first code is drawn or
// confirmed: none opens, or the one the MDM keeps does, and then gets the
// authorization of the lockout of the TPM. Without a TPM, the same.
func TestFirstCodeCut(t *testing.T) {
	private, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	open := func(dir string, c admin.Counter, tpm *fakeLockout) *adminRecovery {
		t.Helper()
		a, err := admin.OpenCounted(filepath.Join(dir, "admin.json"), c, &lockoutSealer{})
		if err != nil {
			t.Fatal(err)
		}
		a.ManagedWhen(func() bool { return true })
		k := newAdminRecovery(a, filepath.Join(dir, "vaults"))
		k.mdmKey = func() []byte { return private.PublicKey().Bytes() }
		k.lockout = &tpmLockout{tpm: tpm, changed: func() {}}
		k.tidyLockout()
		return k
	}
	dir, tpm := t.TempDir(), &fakeLockout{}
	c := &cutCounter{dir: dir, tpm: tpm}
	k := open(dir, c, tpm)
	c.cuts = nil
	first := k.codeToSend()
	drawn := len(c.cuts)
	if first == nil || drawn == 0 {
		t.Fatal("not drawn")
	}
	code, err := orgfile.OpenAdministratorCode(private, first.Id, first.Sealed)
	if err != nil {
		t.Fatal(err)
	}
	if done, err := k.confirmCode(t.Context(), first.Id); !done || err != nil {
		t.Fatal(done, err)
	}
	for i, cut := range c.cuts {
		dir, tpm := t.TempDir(), &cut.tpm
		for name, b := range cut.files {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		k := open(dir, &fakeCounter{value: cut.n}, tpm)
		if !k.administrator.State().Protected {
			if i == len(c.cuts)-1 || !k.administrator.State().Awaiting {
				t.Fatalf("cut %d: %+v", i, k.administrator.State())
			}
			// Drawn before the cut, it is the one the MDM may have kept.
			again := k.codeToSend()
			if again == nil || i >= drawn && !bytes.Equal(again.Id, first.Id) {
				t.Fatalf("cut %d: %v", i, again)
			}
			if done, err := k.confirmCode(t.Context(), again.Id); !done || err != nil {
				t.Fatalf("cut %d: %v %v", i, done, err)
			}
			if !bytes.Equal(again.Id, first.Id) {
				continue
			}
		}
		if err := k.administrator.Unlock(string(code)); err != nil {
			t.Fatalf("cut %d: %v", i, err)
		}
		k.takeLockout(string(code))
		if len(tpm.auth) != lockoutSize || !bytes.Equal(kept(t, k, string(code)), tpm.auth) {
			t.Fatalf("cut %d: no authorization of the lockout", i)
		}
	}
}

// No longer managed before its first code is confirmed, the computer takes
// one chosen on it, required or not; the one drawn is then worth nothing.
func TestFirstCodeNoLongerManaged(t *testing.T) {
	private, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	a, err := admin.Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	managed, required := true, false
	a.ManagedWhen(func() bool { return managed })
	a.RequireCode(func() bool { return required })
	k := newAdminRecovery(a, filepath.Join(t.TempDir(), "vaults"))
	k.mdmKey = func() []byte {
		if !managed {
			return nil
		}
		return private.PublicKey().Bytes()
	}
	first := k.codeToSend()
	if first == nil {
		t.Fatal("not drawn")
	}
	managed = false
	if s := a.State(); !s.Open || s.Awaiting {
		t.Fatalf("no longer managed: %+v", s)
	}
	required = true
	if err := k.setCode("", "a code chosen here"); err != nil {
		t.Fatal(err)
	}
	if done, err := k.confirmCode(t.Context(), first.Id); done || err != nil {
		t.Fatalf("the one dropped confirmed: %v %v", done, err)
	}
	if err := a.Unlock("a code chosen here"); err != nil || k.codeToSend() != nil {
		t.Fatal("not in force", err)
	}
}
