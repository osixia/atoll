package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/tpmclear"
	"github.com/osixia/atoll/agent/internal/tpmcounter"
	"github.com/osixia/atoll/agent/internal/tpmkey"
	"github.com/osixia/atoll/agent/internal/tpmseal"
	"github.com/osixia/atoll/agent/internal/vmtest"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// holding sets tpmHeld for the test.
func holding(t *testing.T, held bool) {
	former := tpmHeld
	tpmHeld = held
	t.Cleanup(func() { tpmHeld = former })
}

// The TPM is marked ready once the first start is over, the signed lock
// or the note in the header, and never while it is not: refused, cut
// between the clear and the new lock, or the header not read while the
// TPM allows its clear. A mark left from a start before goes first.
func TestFirstStartMarksTPMReady(t *testing.T) {
	ready := func(s diskSeal) bool {
		_, err := os.Stat(s.ready)
		return err == nil
	}
	for _, c := range []struct {
		name  string
		sb    byte
		cut   string
		ready bool
	}{
		{"signed lock", 1, "", true},
		{"note, Secure Boot inactive", 0, "", true},
		{"provisional lock not wiped", 1, "systemd-cryptenroll --wipe-slot", true},
		{"clear not forbidden", 1, "TPM2_ClearControl", true},
		{"not cleared", 1, "TPM2_Clear", false},
		{"cleared, no lock", 1, "systemd-cryptenroll --unlock-key-file", false},
		{"cleared, no note", 0, "cryptsetup token import", false},
		{"header not read", 1, "cryptsetup luksDump", false},
	} {
		s, f := sealFixture(t, c.sb, "db-list")
		withSWTPM(t, &s, f)
		dir := t.TempDir()
		s.ready, s.mark = filepath.Join(dir, "tpm-ready"), filepath.Join(dir, "provisional-lock")
		os.WriteFile(s.ready, nil, 0o644)
		f.cut = c.cut
		sealDisks(context.Background(), s)
		f.cut = ""
		if ready(s) != c.ready {
			t.Fatalf("%s: ready %v", c.name, ready(s))
		}
		if !c.ready {
			// The start window says it.
			if b, err := os.ReadFile(s.mark); err != nil || string(b) != markFailed {
				t.Fatalf("%s: mark %q %v", c.name, b, err)
			}
			if heldAtStart(true, s.ready) != true {
				t.Fatalf("%s: not held", c.name)
			}
		}
		if c.cut == "systemd-cryptenroll --unlock-key-file" {
			continue // root lost, the accepted risk
		}
		// The next start ends it.
		sealDisks(context.Background(), s)
		if !ready(s) || heldAtStart(true, s.ready) {
			t.Fatalf("%s: not ready at the next start", c.name)
		}
	}
	// The header not read once the first start is over: the ban of the
	// clear, set only after it, proves it over.
	for _, sb := range []byte{1, 0} {
		s, f := sealFixture(t, sb, "db-list")
		tpm := withSWTPM(t, &s, f)
		dir := t.TempDir()
		s.ready, s.mark = filepath.Join(dir, "tpm-ready"), filepath.Join(dir, "provisional-lock")
		sealDisks(context.Background(), s)
		f.cut = "cryptsetup luksDump"
		sealDisks(context.Background(), s)
		f.cut = ""
		if !ready(s) || heldAtStart(true, s.ready) || tpm.clears != 1 {
			t.Fatalf("Secure Boot %d: header not read after the first start: ready %v, %d clears", sb, ready(s), tpm.clears)
		}
	}
	// Elsewhere than on our ISO, never held.
	if heldAtStart(false, filepath.Join(t.TempDir(), "none")) {
		t.Fatal("held in an added session")
	}
	// Without an encrypted root, nothing to wait for.
	s, f := sealFixture(t, 1, "db-list")
	withSWTPM(t, &s, f)
	os.Remove(filepath.Join(s.mapper, "root"))
	s.ready = filepath.Join(t.TempDir(), "tpm-ready")
	sealDisks(context.Background(), s)
	if heldAtStart(true, s.ready) {
		t.Fatal("held without an encrypted root")
	}
}

// While the TPM is held: the administrator protection closed with no
// file written and no counter defined, no lockout set, no key of the
// computer made in the TPM, no vault made, the refusals said in the
// words of the start window. Once over, all goes on.
func TestTPMHeldWritesNothing(t *testing.T) {
	socket := vmtest.SWTPM(t)
	chip, err := linuxudstpm.Open(socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { chip.Close() })
	defined := func() bool {
		for _, index := range []uint32{tpmcounter.Index, tpmcounter.SecurityIndex} {
			if _, err := (tpm2.NVReadPublic{NVIndex: tpm2.TPMHandle(index)}).Execute(chip); err == nil {
				return true
			}
		}
		return false
	}
	holding(t, true)
	dir := t.TempDir()
	path := filepath.Join(dir, "admin.json")
	a, err := openAdministrator(path, true, tpmseal.AtSocket(socket), heldCounter)
	if !errors.Is(err, errTPMHeld) || a.Allowed() {
		t.Fatalf("administrator: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("files written: %v", entries)
	}
	if err := a.SetCode("code pour essai"); !errors.Is(err, admin.ErrUnavailable) {
		t.Fatalf("code set: %v", err)
	}
	if got := heldError(admin.ErrUnavailable.Error()); got != errTPMHeld.Error() {
		t.Fatalf("said %q", got)
	}
	// The lockout, even with an administrator able to give one.
	k, _ := lockoutAdmin(t, t.TempDir(), &fakeLockout{})
	lockout := &tpmLockout{tpm: tpmseal.AtSocket(socket), changed: func() {}}
	k.lockout = lockout
	holding(t, false)
	if err := k.administrator.SetCode("code pour essai"); err != nil {
		t.Fatal(err)
	}
	holding(t, true)
	lockout.take(k.administrator.RecoveryPublic(), "code pour essai")
	if lockout.held() {
		t.Fatal("lockout set while held")
	}
	// The key of the computer.
	keys := heldKeys{enrollment.TPMKeys{TPM: tpmkey.AtSocket(socket)}}
	if _, _, err := keys.Create(); !errors.Is(err, errTPMHeld) {
		t.Fatalf("key made: %v", err)
	}
	// A vault.
	v, _, calls := testVaults(t)
	if err := v.Create(context.Background(), "right secret", false); !errors.Is(err, errTPMHeld) || *calls != 0 {
		t.Fatalf("vault: %v, %d calls", err, *calls)
	}
	if defined() {
		t.Fatal("counter defined while held")
	}
	// The response says the window's words in place of the closed
	// administrator protection.
	call := withProvisionalLock(func(context.Context, *agentv1.Request) *agentv1.Response {
		return &agentv1.Response{Error: admin.ErrUnavailable.Error()}
	}, true, filepath.Join(t.TempDir(), "none"))
	if r := call(context.Background(), &agentv1.Request{}); r.Error != errTPMHeld.Error() {
		t.Fatalf("said %q", r.Error)
	}
	// Over: the counters, the lockout and its ban.
	holding(t, false)
	lockout.take(k.administrator.RecoveryPublic(), "code pour essai")
	if !lockout.held() {
		t.Fatal("lockout not set once over")
	}
	if forbidden, err := tpmclear.Forbidden(chip); err != nil || !forbidden {
		t.Fatalf("clear not forbidden with the lockout: %v", err)
	}
	if err := v.Create(context.Background(), "right secret", false); errors.Is(err, errTPMHeld) {
		t.Fatal("vault still refused")
	}
}

// The ban of the clear that failed when the lockout got its
// authorization is set at the next check of the administrator code, by
// that authorization, never tried without it.
func TestLockoutForbidsClear(t *testing.T) {
	tpm := &fakeLockout{forbidFail: errors.New("cut")}
	k, _ := lockoutAdmin(t, t.TempDir(), tpm)
	if err := k.setCode("", "the code!"); err != nil {
		t.Fatal(err)
	}
	if len(tpm.auth) == 0 || tpm.forbidden {
		t.Fatal("not the state of the cut")
	}
	// The mode opened by the code: the ban, by the authorization kept.
	call := withRecoveryKey(func(context.Context, *agentv1.Request) *agentv1.Response {
		k.administrator.Unlock("the code!")
		return &agentv1.Response{}
	}, k)
	call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: "the code!"})
	if !tpm.forbidden || tpm.wrong != 0 || !bytes.Equal(kept(t, k, "the code!"), tpm.auth) {
		t.Fatalf("not forbidden at the next check: %d wrong", tpm.wrong)
	}
	// Forbidden already: not asked again.
	calls := tpm.calls
	call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: "the code!"})
	if tpm.calls != calls {
		t.Fatal("asked again")
	}
}
