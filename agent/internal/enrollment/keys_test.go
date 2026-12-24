package enrollment

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/tpmkey"
	"github.com/osixia/atoll/agent/internal/tpmkey/tpmkeytest"
	contract "github.com/osixia/atoll/contracts/enrollment"
)

func openTestStore(t *testing.T, dir string, tpm DeviceKeys) *Store {
	t.Helper()
	store, err := OpenStoreWithTPM(dir, tpm)
	if err != nil {
		t.Fatal(err)
	}
	store.SetFacts(isoFacts)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// With a TPM, the request is signed by a key the TPM holds, the store
// keeping only what that TPM alone loads; a response opens as before.
func TestRequestSignedByTPM(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	tpm := TPMKeys{TPM: tpmkeytest.Emulator(t)}
	dir := storeDir(t)
	store := openTestStore(t, dir, tpm)
	request, err := store.Start(org.file, now)
	if err != nil {
		t.Fatal(err)
	}
	req, err := contract.VerifyRequest(request, sha256.Sum256(org.file), now)
	if err != nil || req.DeviceKeyStorage != storageTPM {
		t.Fatalf("request: %v %v", req.GetDeviceKeyStorage(), err)
	}
	state, err := store.read()
	if err != nil || state.DeviceSigningStorage != storageTPM || len(state.DeviceSigningTpmPublic) == 0 {
		t.Fatalf("state: %v", err)
	}
	key, err := tpm.Load(state.DeviceSigningTpmPublic, state.DeviceSigningPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	point, _ := key.Public().(interface{ Bytes() ([]byte, error) }).Bytes()
	if !bytes.Equal(point, req.DeviceSigningKey) {
		t.Fatal("request not bound to the TPM key")
	}

	// After its expiry, signed again by the same TPM key.
	later := now.Add(contract.MaxValidity)
	again, err := openTestStore(t, dir, tpm).Start(org.file, later)
	if err != nil || bytes.Equal(again, request) {
		t.Fatalf("renewal: %v", err)
	}
	renewed, err := contract.VerifyRequest(again, sha256.Sum256(org.file), later)
	if err != nil || !bytes.Equal(renewed.DeviceSigningKey, req.DeviceSigningKey) {
		t.Fatalf("renewed by another key: %v", err)
	}

	store = openTestStore(t, dir, tpm)
	if err := store.Accept(org.respond(t, again, "ATOLL-1", nil, later, later.Add(time.Hour)), later); err != nil {
		t.Fatal(err)
	}
}

// Without a TPM, a software key, said in the request.
func TestRequestSignedInSoftware(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	store := openTestStore(t, storeDir(t), nil)
	request, err := store.Start(org.file, now)
	if err != nil {
		t.Fatal(err)
	}
	req, err := contract.VerifyRequest(request, sha256.Sum256(org.file), now)
	if err != nil || req.DeviceKeyStorage != storageSoftware {
		t.Fatalf("request: %v %v", req.GetDeviceKeyStorage(), err)
	}
	if err := store.Accept(org.respond(t, request, "ATOLL-1", nil, now, now.Add(time.Hour)), now); err != nil {
		t.Fatal(err)
	}
}

// unanswering is a TPM that does not answer.
type unanswering struct{}

func (unanswering) Create() ([]byte, []byte, error) { return nil, nil, errors.New("no answer") }

func (unanswering) Load([]byte, []byte) (crypto.Signer, error) { return nil, errors.New("no answer") }

// A TPM cleared or replaced, or gone, no longer holds the key: the
// enrollment starts again with new keys while no response is accepted. A
// TPM that does not answer is an error, never a fall back on software.
func TestLostTPMKey(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	first := tpmkeytest.Emulator(t)
	dir := storeDir(t)
	request, err := openTestStore(t, dir, TPMKeys{TPM: first}).Start(org.file, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openTestStore(t, storeDir(t), unanswering{}).Start(org.file, now); err == nil {
		t.Fatal("began without the TPM answering")
	}
	if again, err := openTestStore(t, dir, unanswering{}).Start(org.file, now); err != nil || !bytes.Equal(again, request) {
		t.Fatalf("valid request lost while the TPM does not answer: %v", err)
	}
	if _, err := openTestStore(t, dir, unanswering{}).Start(org.file, now.Add(contract.MaxValidity)); err == nil {
		t.Fatal("renewed without the TPM answering")
	}

	replaced, err := openTestStore(t, dir, TPMKeys{TPM: tpmkeytest.Emulator(t)}).Start(org.file, now)
	if err != nil || bytes.Equal(replaced, request) {
		t.Fatalf("other TPM: %v", err)
	}
	req, err := contract.VerifyRequest(replaced, sha256.Sum256(org.file), now)
	if err != nil || req.DeviceKeyStorage != storageTPM {
		t.Fatalf("other TPM: %v", err)
	}

	gone, err := openTestStore(t, dir, nil).Start(org.file, now)
	if err != nil || bytes.Equal(gone, replaced) {
		t.Fatalf("TPM gone: %v", err)
	}
	if req, err := contract.VerifyRequest(gone, sha256.Sum256(org.file), now); err != nil || req.DeviceKeyStorage != storageSoftware {
		t.Fatalf("TPM gone: %v", err)
	}

	// A response accepted stays, its key lost or not.
	store := openTestStore(t, dir, nil)
	if err := store.Accept(org.respond(t, gone, "ATOLL-1", nil, now, now.Add(time.Hour)), now); err != nil {
		t.Fatal(err)
	}
	if _, err := openTestStore(t, dir, TPMKeys{TPM: tpmkey.AtSocket(t.TempDir() + "/none")}).Start(org.file, now); err == nil {
		t.Fatal("started again after a response was accepted")
	}
}

// The Linux of an added session may protect the owner hierarchy: the key
// is then made in software, and the request says so.
func TestRequestSignedInSoftwareUnderProtectedOwner(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	chip := tpmkeytest.Emulator(t)
	tpmkeytest.ProtectOwner(t, chip)
	request, err := openTestStore(t, storeDir(t), TPMKeys{TPM: chip}).Start(org.file, now)
	if err != nil {
		t.Fatal(err)
	}
	if req, err := contract.VerifyRequest(request, sha256.Sum256(org.file), now); err != nil || req.DeviceKeyStorage != storageSoftware {
		t.Fatalf("request: %v %v", req.GetDeviceKeyStorage(), err)
	}
}
