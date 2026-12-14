package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/tpmseal"
)

// fakeLockout is the lockout of a TPM: its authorization, and the calls a
// wrong one would have cost.
type fakeLockout struct {
	auth    []byte
	wrong   int
	waiting bool
}

func (f *fakeLockout) Lockout() (tpmseal.Lockout, error) {
	return tpmseal.Lockout{Protected: len(f.auth) > 0, Waiting: f.waiting, MaxTries: 10, Interval: 600}, nil
}

func (f *fakeLockout) LockoutParameters(auth []byte, _, _, _ uint32) error {
	if !bytes.Equal(auth, f.auth) {
		f.wrong++
		return tpmseal.ErrAuth
	}
	return nil
}

func (f *fakeLockout) LockoutReset(auth []byte) error {
	if !bytes.Equal(auth, f.auth) {
		f.wrong++
		return tpmseal.ErrAuth
	}
	f.waiting = false
	return nil
}

func (f *fakeLockout) ChangeLockout(old, auth []byte) error {
	if !bytes.Equal(old, f.auth) {
		f.wrong++
		return tpmseal.ErrAuth
	}
	f.auth = bytes.Clone(auth)
	return nil
}

func TestLockoutFollowsAdminCode(t *testing.T) {
	dir := t.TempDir()
	a, err := admin.Open(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	vaults := filepath.Join(dir, "vaults")
	k := newAdminRecovery(a, vaults)
	tpm := &fakeLockout{}
	changed := 0
	k.lockout = &tpmLockout{tpm: tpm, changed: func() { changed++ }}
	if err := k.setCode("", "first code"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tpm.auth, lockoutAuth("first code")) || changed != 1 {
		t.Fatalf("set: %x, %d changed", tpm.auth, changed)
	}
	if err := k.setCode("first code", "second code"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tpm.auth, lockoutAuth("second code")) {
		t.Fatal("not changed with the code")
	}
	// A wrong current code never reaches the TPM, whose lockout it would
	// block; nor does a code ChangeCode would refuse.
	if err := k.setCode("wrong code", "third code"); !errors.Is(err, admin.ErrWrong) {
		t.Fatalf("wrong current: %v", err)
	}
	if err := k.setCode("second code", "short"); !errors.Is(err, admin.ErrShort) {
		t.Fatalf("short: %v", err)
	}
	if tpm.wrong != 0 || !bytes.Equal(tpm.auth, lockoutAuth("second code")) {
		t.Fatalf("the TPM changed: %d wrong", tpm.wrong)
	}
	// Vaults rely on it: the code may not go, the lockout stays.
	if err := os.MkdirAll(vaults, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaults, "p1.luks"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := k.setCode("second code", ""); !errors.Is(err, errRecoveryKept) || len(tpm.auth) == 0 {
		t.Fatalf("removed with vaults: %v", err)
	}
	os.Remove(filepath.Join(vaults, "p1.luks"))
	if err := k.setCode("second code", ""); err != nil {
		t.Fatal(err)
	}
	if len(tpm.auth) != 0 || tpm.wrong != 0 {
		t.Fatalf("removed: %x, %d wrong", tpm.auth, tpm.wrong)
	}
}

func TestLockoutTaken(t *testing.T) {
	tpm := &fakeLockout{}
	l := &tpmLockout{tpm: tpm, changed: func() {}}
	// A code set before: taken at the next opening of the mode.
	l.take("an old code")
	if !bytes.Equal(tpm.auth, lockoutAuth("an old code")) {
		t.Fatal("not taken")
	}
	// Set already: never taken again over it.
	l.take("another code")
	if !bytes.Equal(tpm.auth, lockoutAuth("an old code")) || tpm.wrong != 0 {
		t.Fatal("taken over a lockout set")
	}
	// Nowhere but on our ISO.
	var none *tpmLockout
	none.take("a code")
	if none.held() {
		t.Fatal("held without a TPM")
	}
}

func TestLockoutReset(t *testing.T) {
	tpm := &fakeLockout{}
	l := &tpmLockout{tpm: tpm, changed: func() {}}
	if err := l.reset("a code"); !errors.Is(err, errLockoutNone) {
		t.Fatalf("nothing held: %v", err)
	}
	l.take("the code")
	tpm.waiting = true
	if err := l.reset("not the code"); !errors.Is(err, errLockoutWrong) || !l.waiting() {
		t.Fatalf("wrong code: %v", err)
	}
	if err := l.reset("the code"); err != nil || l.waiting() {
		t.Fatalf("right code: %v", err)
	}
}
