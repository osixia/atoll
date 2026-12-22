package tpmseal

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

const testIndex = 0x01800A72

func TestIndex(t *testing.T) {
	tpm := emulator(t)
	if mark, err := tpm.IndexMark(testIndex); err != nil || mark != nil {
		t.Fatalf("none yet: %x %v", mark, err)
	}
	mark := bytes.Repeat([]byte{3}, 32)
	auth, wrong := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	data := bytes.Repeat([]byte{9}, IndexSize)
	if err := tpm.DefineIndex(testIndex, mark, auth, data); err != nil {
		t.Fatal(err)
	}
	if got, err := tpm.IndexMark(testIndex); err != nil || !bytes.Equal(got, mark) {
		t.Fatalf("mark: %x %v", got, err)
	}
	if got, err := tpm.ReadIndex(testIndex, auth); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read: %x %v", got, err)
	}
	if _, err := tpm.ReadIndex(testIndex, wrong); !errors.Is(err, ErrAuth) {
		t.Fatalf("read by a wrong value: %v", err)
	}
	if err := tpm.WriteIndex(testIndex, wrong, data); !errors.Is(err, ErrAuth) {
		t.Fatalf("written by a wrong value: %v", err)
	}
	next := bytes.Repeat([]byte{8}, IndexSize)
	if err := tpm.WriteIndex(testIndex, auth, next); err != nil {
		t.Fatal(err)
	}
	if got, err := tpm.ReadIndex(testIndex, auth); err != nil || !bytes.Equal(got, next) {
		t.Fatalf("written: %x %v", got, err)
	}
	// Made again over itself: the new one alone.
	if err := tpm.DefineIndex(testIndex, mark, wrong, data); err != nil {
		t.Fatal(err)
	}
	if _, err := tpm.ReadIndex(testIndex, auth); !errors.Is(err, ErrAuth) {
		t.Fatalf("the one of before: %v", err)
	}
	if err := tpm.UndefineIndex(testIndex); err != nil {
		t.Fatal(err)
	}
	if got, err := tpm.IndexMark(testIndex); err != nil || got != nil {
		t.Fatalf("removed: %x %v", got, err)
	}
	if err := tpm.UndefineIndex(testIndex); err != nil {
		t.Fatalf("none to remove: %v", err)
	}
}

// An index of another at the handle is neither read, nor removed, nor
// replaced.
func TestIndexNotOurs(t *testing.T) {
	tpm := emulator(t)
	device, _, done, err := tpm.open()
	if err != nil {
		t.Fatal(err)
	}
	_, err = tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex:    testIndex,
			NameAlg:    tpm2.TPMAlgSHA256,
			Attributes: tpm2.TPMANV{AuthRead: true, AuthWrite: true, OwnerRead: true, NT: tpm2.TPMNTOrdinary},
			AuthPolicy: tpm2.TPM2BDigest{Buffer: bytes.Repeat([]byte{3}, 32)},
			DataSize:   IndexSize,
		}),
	}.Execute(device)
	done()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tpm.IndexMark(testIndex); !errors.Is(err, ErrNotOurs) {
		t.Fatalf("mark: %v", err)
	}
	if err := tpm.UndefineIndex(testIndex); !errors.Is(err, ErrNotOurs) {
		t.Fatalf("removed: %v", err)
	}
	if err := tpm.DefineIndex(testIndex, bytes.Repeat([]byte{3}, 32), nil, make([]byte, IndexSize)); !errors.Is(err, ErrNotOurs) {
		t.Fatalf("replaced: %v", err)
	}
}

// The index is counted by the lockout as the sealed objects: refused while
// the TPM waits, given back by the authorization of the lockout, which the
// wait does not touch.
func TestIndexWaitsWithTheTPM(t *testing.T) {
	tpm := emulator(t)
	lockout := bytes.Repeat([]byte{7}, 32)
	if err := tpm.ChangeLockout(nil, lockout); err != nil {
		t.Fatal(err)
	}
	if err := tpm.LockoutParameters(lockout, 2, 600, 1); err != nil {
		t.Fatal(err)
	}
	auth, wrong := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	data := bytes.Repeat([]byte{9}, IndexSize)
	if err := tpm.DefineIndex(testIndex, bytes.Repeat([]byte{3}, 32), auth, data); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := tpm.ReadIndex(testIndex, wrong); !errors.Is(err, ErrAuth) {
			t.Fatalf("wrong: %v", err)
		}
	}
	if l, err := tpm.Lockout(); err != nil || !l.Waiting {
		t.Fatalf("not waiting after wrong values of the index: %+v %v", l, err)
	}
	if _, err := tpm.ReadIndex(testIndex, auth); !errors.Is(err, ErrLockout) {
		t.Fatalf("read while the TPM waits: %v", err)
	}
	if err := tpm.LockoutReset(lockout); err != nil {
		t.Fatalf("reset while the TPM waits: %v", err)
	}
	if got, err := tpm.ReadIndex(testIndex, auth); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("after the reset: %x %v", got, err)
	}
}
