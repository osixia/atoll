package tpmclear

import (
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"

	"github.com/osixia/atoll/agent/internal/vmtest"
)

// On a disposable TPM: cleared by the lockout hierarchy, its storage seed
// changes; forbidden, it refuses a clear, and the lockout cannot lift the
// ban, the platform alone can.
func TestClearThenForbid(t *testing.T) {
	chip, err := linuxudstpm.Open(vmtest.SWTPM(t))
	if err != nil {
		t.Fatal(err)
	}
	defer chip.Close()
	srk := func() []byte {
		r, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(chip)
		if err != nil {
			t.Fatal(err)
		}
		tpm2.FlushContext{FlushHandle: r.ObjectHandle}.Execute(chip)
		return r.Name.Buffer
	}
	if forbidden, err := Forbidden(chip); err != nil || forbidden {
		t.Fatalf("%v %v", forbidden, err)
	}
	if held, err := LockoutHeld(chip); err != nil || held {
		t.Fatalf("%v %v", held, err)
	}
	before := srk()
	if err := Clear(chip); err != nil {
		t.Fatal(err)
	}
	if string(srk()) == string(before) {
		t.Fatal("same storage key after the clear")
	}
	if err := Forbid(chip); err != nil {
		t.Fatal(err)
	}
	if forbidden, err := Forbidden(chip); err != nil || !forbidden {
		t.Fatalf("%v %v", forbidden, err)
	}
	if err := Clear(chip); !errors.Is(err, tpm2.TPMRCDisabled) {
		t.Fatalf("cleared while forbidden: %v", err)
	}
	if err := clearControl(chip, false, nil); err == nil {
		t.Fatal("ban lifted by the lockout")
	}
	// Forbidding again is no error.
	if err := Forbid(chip); err != nil {
		t.Fatal(err)
	}
}

// The lockout given an authorization, the clear is forbidden by it; a
// try without it would cost the recovery time of the lockout, never made:
// the TPM tells that the lockout has one.
func TestForbidWithAuthorization(t *testing.T) {
	chip, err := linuxudstpm.Open(vmtest.SWTPM(t))
	if err != nil {
		t.Fatal(err)
	}
	defer chip.Close()
	auth := []byte("authorization of the lockout")
	if _, err := (tpm2.HierarchyChangeAuth{AuthHandle: tpm2.TPMRHLockout, NewAuth: tpm2.TPM2BAuth{Buffer: auth}}).Execute(chip); err != nil {
		t.Fatal(err)
	}
	if held, err := LockoutHeld(chip); err != nil || !held {
		t.Fatalf("%v %v", held, err)
	}
	if forbidden, err := Forbidden(chip); err != nil || forbidden {
		t.Fatalf("%v %v", forbidden, err)
	}
	if err := ForbidWith(chip, auth); err != nil {
		t.Fatal(err)
	}
	if forbidden, err := Forbidden(chip); err != nil || !forbidden {
		t.Fatalf("%v %v", forbidden, err)
	}
	if err := Clear(chip); err == nil {
		t.Fatal("cleared while forbidden")
	}
}
