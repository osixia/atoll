package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/fido2"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/contracts/policy"
)

// The key of the administrator is reached as that of a vault: refused
// where no key can serve, the absence of a key said as for a vault, a key
// that has none of the credentials refused without more.
func TestAdminKeyReach(t *testing.T) {
	fido2Available = func() bool { return true }
	t.Cleanup(func() { fido2Available = fido2.Available })
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := x509.MarshalPKIXPublicKey(&private.PublicKey)
	keys := []admin.SecurityKey{{Credential: []byte("a"), Public: public}, {Credential: []byte("b"), Public: public}}
	v := &vaults{}
	if _, err := v.proveAdminKey(context.Background(), "1234", keys); err != errAdminKeyNotOffered {
		t.Fatalf("not offered: %v", err)
	}
	v.holdKey = func() (string, func(), error) { return "", nil, usbvm.ErrNoSecurityKey }
	v.fido = fido2.Tool{Run: func(context.Context, string, []string, []byte, []byte) ([]byte, []byte, error) {
		return nil, []byte("fido2-assert: fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS"), errors.New("exit status 1")
	}}
	if _, err := v.proveAdminKey(context.Background(), "1234", keys); err != usbvm.ErrNoSecurityKey {
		t.Fatalf("no key: %v", err)
	}
	released := false
	v.holdKey = func() (string, func(), error) { return "/dev/hidraw3", func() { released = true }, nil }
	if _, err := v.proveAdminKey(context.Background(), "1234", keys); err != errAdminKeyOther || !released {
		t.Fatalf("other key: %v %v", err, released)
	}
	// Never without the code of the key.
	if _, err := v.proveAdminKey(context.Background(), "", keys); err != errAdminKeyPIN {
		t.Fatalf("without the code of the key: %v", err)
	}
	if _, err := v.registerAdminKey(context.Background(), "", nil); err == nil {
		t.Fatal("registered from a failing tool")
	}
}

// A key without a code gets one at its registration, of the fewest
// characters a key of a vault takes; one that has its own keeps it.
func TestAdminKeyGetsCode(t *testing.T) {
	fido2Available = func() bool { return true }
	t.Cleanup(func() { fido2Available = fido2.Available })
	hasPIN := false
	var set []string
	v := &vaults{policy: func() policy.Policy { return policy.Policy{} }}
	v.holdKey = func() (string, func(), error) { return "/dev/hidraw3", func() {}, nil }
	v.fido = fido2.Tool{Run: func(_ context.Context, name string, args []string, stdin, _ []byte) ([]byte, []byte, error) {
		switch {
		case name == "fido2-token" && args[0] == "-I":
			if hasPIN {
				return []byte("options: rk, up, clientPin\n"), nil, nil
			}
			return []byte("options: rk, up, noclientPin\n"), nil, nil
		case name == "fido2-token" && args[0] == "-S":
			set = append(set, string(stdin))
			hasPIN = true
			return nil, nil, nil
		}
		return nil, []byte("fido2-cred: FIDO_ERR_OPERATION_DENIED"), errors.New("exit status 1")
	}}
	ctx := context.Background()
	if _, err := v.registerAdminKey(ctx, "1234", nil); err == nil || len(set) != 0 {
		t.Fatalf("code too short given: %v %q", err, set)
	}
	if _, err := v.registerAdminKey(ctx, "123456", nil); !errors.Is(err, errAdminKeyTouch) || len(set) != 1 || set[0] != "123456\n123456\n" {
		t.Fatalf("code given: %v %q", err, set)
	}
	// Its own code kept, even short.
	if _, err := v.registerAdminKey(ctx, "4321", nil); !errors.Is(err, errAdminKeyTouch) || len(set) != 1 {
		t.Fatalf("own code: %v %q", err, set)
	}
}

// adminKeyProver is the key of the administrator: proved only under its
// code, touched, each proof asked again; refused counts those it refused.
type adminKeyProver struct {
	touched        bool
	asked, refused int
}

const adminKeyCode = "4321"

func (p *adminKeyProver) prove(_ context.Context, pin string, keys []admin.SecurityKey) (string, error) {
	p.asked++
	if pin != adminKeyCode || !p.touched {
		p.refused++
		return "", errAdminKeyPIN
	}
	return keys[0].ID(), nil
}

// The computer requiring a key of the administrator, the recovery of a
// vault and the end of the wait of the TPM by the administrator code ask it
// too, under its code, each time; refused without a key registered, nor
// asked in the mode open, nor once the rule is lifted (ARCHITECTURE.md
// 12.10).
func TestRecoveryAndTPMAskAdminKey(t *testing.T) {
	const code = "the code!"
	tpm := &fakeLockout{}
	k, _ := lockoutAdmin(t, t.TempDir(), tpm)
	a := k.administrator
	if err := k.setCode("", code); err != nil {
		t.Fatal(err)
	}
	var required atomic.Bool
	key := &adminKeyProver{}
	a.RequireKey(required.Load, key.prove)
	required.Store(true)
	ctx := context.Background()
	tpm.waiting, tpm.failures = true, 10
	// No key registered: both refused, the TPM left waiting.
	if err := k.endWait(ctx, code, adminKeyCode, nil); !errors.Is(err, admin.ErrKeyMissing) || !tpm.waiting {
		t.Fatalf("no key, end of the wait: %v", err)
	}
	if _, err := k.private(code); !errors.Is(err, admin.ErrKeyMissing) {
		t.Fatalf("no key, recovery: %v", err)
	}
	if err := a.AddKey(code, func() (admin.SecurityKey, error) {
		return admin.SecurityKey{Credential: []byte("k1"), Public: []byte("public k1")}, nil
	}); err != nil {
		t.Fatal(err)
	}
	a.Lock()
	// A wrong administrator code: refused before the key is asked.
	if err := k.endWait(ctx, "not the code", adminKeyCode, nil); !errors.Is(err, admin.ErrWrong) || key.asked != 0 {
		t.Fatalf("wrong code: %v %d", err, key.asked)
	}
	// The code alone, the key not touched, or touched without its code:
	// refused, the TPM still waiting.
	if err := k.endWait(ctx, code, adminKeyCode, nil); err == nil || !tpm.waiting {
		t.Fatalf("not touched: %v", err)
	}
	key.touched = true
	if err := k.endWait(ctx, code, "", nil); err == nil || !tpm.waiting {
		t.Fatalf("without the code of the key: %v", err)
	}
	if _, err := k.private(code); err == nil {
		t.Fatal("recovery without the code of the key")
	}
	// Code and key: the wait ends, the recovery keys are given.
	if err := k.endWait(ctx, code, adminKeyCode, nil); err != nil || tpm.waiting {
		t.Fatalf("code and key: %v", err)
	}
	if _, err := k.privateProved(ctx, code, adminKeyCode, nil); err != nil {
		t.Fatalf("recovery by code and key: %v", err)
	}
	// Each one asks the key again: a proof does not serve twice.
	asked := key.asked
	key.touched = false
	if _, err := k.privateProved(ctx, code, adminKeyCode, nil); err == nil || key.asked != asked+1 {
		t.Fatalf("proof served again: %v", err)
	}
	// The mode open, by code and key: not asked again.
	key.touched = true
	if err := a.UnlockContext(ctx, code, adminKeyCode); err != nil {
		t.Fatal(err)
	}
	asked = key.asked
	if _, err := k.private(code); err != nil || key.asked != asked {
		t.Fatalf("in the mode: %v %d", err, key.asked-asked)
	}
	// Lifted, the code alone again.
	a.Lock()
	required.Store(false)
	if _, err := k.private(code); err != nil || key.asked != asked {
		t.Fatalf("lifted: %v", err)
	}
}

// Letting a person in by the administrator code asks the key too.
func TestAdmitAsksAdminKey(t *testing.T) {
	a, _, _ := testAdmissions(t)
	refused := errors.New("key refused")
	var asked int
	a.checkAdminKey = func(context.Context, string) (string, error) {
		asked++
		// The state is served while the key is waited for.
		if a.State().Admitted {
			t.Error("let in before the key")
		}
		return "", refused
	}
	if err := a.Admit("mauvais"); !errors.Is(err, errAdmissionWrong) || asked != 0 {
		t.Fatalf("wrong code: %v %d", err, asked)
	}
	if err := a.Admit("code administrateur"); !errors.Is(err, refused) || asked != 1 || a.isAdmitted("p1") {
		t.Fatalf("without the key: %v", err)
	}
	a.checkAdminKey = func(context.Context, string) (string, error) { return "", nil }
	if err := a.Admit("code administrateur"); err != nil || !a.isAdmitted("p1") {
		t.Fatalf("with the key: %v", err)
	}
}
