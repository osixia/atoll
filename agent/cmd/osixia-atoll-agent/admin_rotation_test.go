package main

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/orgfile"
)

// On a computer managed by an MDM, each use of the administrator code
// draws a new one beside it, its authorization of the lockout of the TPM
// copied under it; the code of now keeps opening all, the uses that follow
// keep the same change, until the MDM confirms it: the new code then
// alone, the index of the code of before gone. Without an MDM, nothing.
func TestCodeDrawnAfterUse(t *testing.T) {
	dir := t.TempDir()
	tpm := &fakeLockout{}
	k, _ := lockoutAdmin(t, dir, tpm)
	private, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	mdmKey := private.PublicKey().Bytes()
	var managed []byte
	k.mdmKey = func() []byte { return managed }
	// Without an MDM, the code set is not drawn again.
	if err := k.setCode("", "first code"); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.administrator.Rotation(); ok || len(tpm.indexes) != 1 {
		t.Fatal("code drawn without an MDM")
	}
	value := bytes.Clone(tpm.auth)
	managed = mdmKey
	if err := k.endWait(context.Background(), "first code", "", nil); err != nil {
		t.Fatal(err)
	}
	r, ok := k.administrator.Rotation()
	if !ok || len(tpm.indexes) != 2 {
		t.Fatalf("no code drawn after a use: %d indexes", len(tpm.indexes))
	}
	next, err := orgfile.OpenAdministratorCode(private, r.ID, r.Sealed)
	if err != nil || len(next) != admin.DrawnLength {
		t.Fatalf("code for the MDM: %v", err)
	}
	if sent := k.codeToSend(); !bytes.Equal(sent.GetId(), r.ID) || !bytes.Equal(sent.GetSealed(), r.Sealed) {
		t.Fatal("not the change sent")
	}
	// The TPM keeps its value, read by both codes.
	if !bytes.Equal(tpm.auth, value) || !bytes.Equal(kept(t, k, "first code"), value) {
		t.Fatal("value changed before the confirmation")
	}
	if auth, err := k.lockout.open(r.Public, string(next)); err != nil || !bytes.Equal(auth, value) {
		t.Fatalf("not under the code drawn: %v", err)
	}
	// Another use, a restart: the same change.
	if _, err := k.private("first code"); err != nil {
		t.Fatal(err)
	}
	k, _ = lockoutAdmin(t, dir, tpm)
	k.mdmKey = func() []byte { return managed }
	k.tidyLockout()
	if again, ok := k.administrator.Rotation(); !ok || !bytes.Equal(again.ID, r.ID) || len(tpm.indexes) != 2 {
		t.Fatal("change not kept")
	}
	// A confirmation of another change changes nothing.
	if done, err := k.confirmCode(context.Background(), make([]byte, orgfile.AdministratorCodeID)); done || err != nil {
		t.Fatal("another change confirmed")
	}
	if done, err := k.confirmCode(context.Background(), r.ID); !done || err != nil {
		t.Fatalf("confirmed: %v", err)
	}
	if err := k.administrator.Check("first code"); !errors.Is(err, admin.ErrWrong) {
		t.Fatalf("code of before after the confirmation: %v", err)
	}
	if len(tpm.indexes) != 1 || !bytes.Equal(kept(t, k, string(next)), value) || tpm.wrong != 0 || tpm.indexWrong != 0 {
		t.Fatalf("lockout after the confirmation: %d indexes", len(tpm.indexes))
	}
	if k.codeToSend() != nil {
		t.Fatal("change still sent")
	}
	// Its use draws another one.
	if _, err := k.private(string(next)); err != nil {
		t.Fatal(err)
	}
	second, ok := k.administrator.Rotation()
	if !ok || bytes.Equal(second.ID, r.ID) {
		t.Fatal("no code drawn after the use of the code drawn")
	}
	// Sealed for another key of the MDM: drawn again at the next use.
	other, _ := orgfile.KEM.GenerateKey()
	managed = other.PublicKey().Bytes()
	if _, err := k.private(string(next)); err != nil {
		t.Fatal(err)
	}
	third, ok := k.administrator.Rotation()
	if !ok || bytes.Equal(third.ID, second.ID) || len(tpm.indexes) != 2 {
		t.Fatal("change for the key of before kept")
	}
	// The computer no longer managed: dropped at the next use.
	managed = nil
	if _, err := k.private(string(next)); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.administrator.Rotation(); ok || len(tpm.indexes) != 1 {
		t.Fatal("change kept without an MDM")
	}
	// A change of the code here: the code set drawn again with an MDM.
	managed = mdmKey
	if err := k.administrator.Unlock(string(next)); err != nil {
		t.Fatal(err)
	}
	if err := k.setCode(string(next), "chosen code"); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.administrator.Rotation(); !ok || len(tpm.indexes) != 2 || !bytes.Equal(kept(t, k, "chosen code"), tpm.auth) {
		t.Fatal("code chosen not drawn again")
	}
	// Changed again while a change waits: it goes, another is drawn.
	before, _ := k.administrator.Rotation()
	if err := k.setCode("chosen code", "another code"); err != nil {
		t.Fatal(err)
	}
	if after, ok := k.administrator.Rotation(); !ok || bytes.Equal(after.ID, before.ID) || len(tpm.indexes) != 2 || tpm.wrong != 0 {
		t.Fatal("change of before kept")
	}
	if done, _ := k.confirmCode(context.Background(), before.ID); done {
		t.Fatal("change dropped confirmed")
	}
}

// A new value the TPM takes at the opening of the mode, while a code drawn
// waits without it, drops that code: drawn again with the value.
func TestCodeDrawnFollowsTheLockout(t *testing.T) {
	dir := t.TempDir()
	tpm := &fakeLockout{}
	k, _ := lockoutAdmin(t, dir, tpm)
	private, _ := orgfile.KEM.GenerateKey()
	k.mdmKey = func() []byte { return private.PublicKey().Bytes() }
	// The TPM not reached at the setting: a code drawn without a value.
	tpm.fail = errors.New("cut")
	if err := k.setCode("", "first code"); err != nil || k.lockout.held() {
		t.Fatalf("not the state of the cut: %v", err)
	}
	before, ok := k.administrator.Rotation()
	if !ok {
		t.Fatal("no code drawn")
	}
	k.administrator.Lock()
	unlock := withRecoveryKey(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		response := &agentv1.Response{}
		if err := k.administrator.Unlock(r.AdminCode); err != nil {
			response.Error = err.Error()
		}
		return response
	}, k)
	if response := unlock(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: "first code"}); response.Error != "" {
		t.Fatal(response.Error)
	}
	after, ok := k.administrator.Rotation()
	if !k.lockout.held() || !ok || bytes.Equal(after.ID, before.ID) || len(tpm.indexes) != 2 {
		t.Fatal("code drawn without the value of the TPM kept")
	}
	next, err := orgfile.OpenAdministratorCode(private, after.ID, after.Sealed)
	if err != nil {
		t.Fatal(err)
	}
	if done, err := k.confirmCode(context.Background(), after.ID); !done || err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kept(t, k, string(next)), tpm.auth) {
		t.Fatal("value of the TPM not under the code drawn")
	}
}
