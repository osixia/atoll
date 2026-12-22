package tpmkey_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
	. "github.com/osixia/atoll/agent/internal/tpmkey"
	"github.com/osixia/atoll/agent/internal/tpmkey/tpmkeytest"
)

var Emulator = tpmkeytest.Emulator

func TestKeySignsAndStaysInTPM(t *testing.T) {
	tpm := Emulator(t)
	public, private, err := tpm.Create()
	if err != nil {
		t.Fatal(err)
	}
	key, err := tpm.Load(public, private)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("request"))
	sig, err := key.Sign(nil, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(key.Public().(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("signature does not verify")
	}
	if _, err := key.Sign(nil, digest[:], crypto.SHA512); err == nil {
		t.Fatal("signed with another hash")
	}

	// Loaded again, as after a restart.
	again, err := tpm.Load(public, private)
	if err != nil || !again.Public().(*ecdsa.PublicKey).Equal(key.Public()) {
		t.Fatalf("load again: %v", err)
	}

	// The TPM refuses to give the key out.
	tr, err := linuxudstpm.Open(tpm.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	p, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	srk := tpm2.NamedHandle{Handle: p.ObjectHandle, Name: p.Name}
	done := func() { tpm2.FlushContext{FlushHandle: p.ObjectHandle}.Execute(tr) }
	pub, _ := tpm2.Unmarshal[tpm2.TPM2BPublic](public)
	priv, _ := tpm2.Unmarshal[tpm2.TPM2BPrivate](private)
	l, err := tpm2.Load{ParentHandle: srk, InPublic: *pub, InPrivate: *priv}.Execute(tr)
	if err != nil {
		done()
		t.Fatal(err)
	}
	_, err = tpm2.Duplicate{
		ObjectHandle:    tpm2.NamedHandle{Handle: l.ObjectHandle, Name: l.Name},
		NewParentHandle: tpm2.NamedHandle{Handle: tpm2.TPMRHNull},
		Symmetric:       tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
	}.Execute(tr)
	tpm2.FlushContext{FlushHandle: l.ObjectHandle}.Execute(tr)
	done()
	if err == nil {
		t.Fatal("the TPM duplicated the key")
	}

	// A public part other than the template is refused.
	other := bytes.Clone(public)
	other[len(other)-70] ^= 1
	if _, err := tpm.Load(other, private); err == nil {
		t.Fatal("loaded a changed public part")
	}
}

// Cleared, or another TPM: the key is lost, and said so.
func TestKeyLost(t *testing.T) {
	tpm := Emulator(t)
	public, private, err := tpm.Create()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Emulator(t).Load(public, private); !errors.Is(err, ErrLost) {
		t.Fatalf("another TPM: %v", err)
	}
	tr, err := linuxudstpm.Open(tpm.Path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tpm2.Clear{AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHLockout, Auth: tpm2.PasswordAuth(nil)}}.Execute(tr)
	tr.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tpm.Load(public, private); !errors.Is(err, ErrLost) {
		t.Fatalf("cleared TPM: %v", err)
	}
}

// Without its device, the TPM is not lost: an error to retry.
func TestNoDevice(t *testing.T) {
	tpm := AtSocket(filepath.Join(t.TempDir(), "none"))
	if _, _, err := tpm.Create(); err == nil {
		t.Fatal("created without a TPM")
	}
}

func TestOwnerProtected(t *testing.T) {
	tpm := Emulator(t)
	tpmkeytest.ProtectOwner(t, tpm)
	if _, _, err := tpm.Create(); !errors.Is(err, ErrOwnerAuth) {
		t.Fatalf("create under a protected owner: %v", err)
	}
}
