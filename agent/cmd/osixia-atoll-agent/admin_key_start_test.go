package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/fido2"
	"github.com/osixia/atoll/agent/internal/holders"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// startKey is a computer at its start that requires a key of the
// administrator.
type startKey struct {
	k              *adminKeyStart
	vaults         *vaults
	recovery       *adminRecovery
	tpm            *fakeLockout
	computer, open atomic.Bool
	noVM           atomic.Bool
	vm             *usbvm.Manager
	// plugged: a key is in; right: that of the administrator, touched;
	// blocks: it waits for a touch until the end of the proof.
	plugged, right, blocks atomic.Bool
	call                   func(context.Context, *agentv1.Request) *agentv1.Response
}

const startKeyCode = "the code!"

func newStartKey(t *testing.T) *startKey {
	t.Helper()
	fido2Available = func() bool { return true }
	t.Cleanup(func() { fido2Available = fido2.Available })
	s := &startKey{tpm: &fakeLockout{}}
	s.vm = &usbvm.Manager{}
	s.k = newAdminKeyStart(func() bool { return !s.open.Load() }, func() {})
	s.k.reach(func() holders.Holder {
		if s.computer.Load() {
			return holders.Computer
		}
		return holders.VM
	}, func() *usbvm.Manager {
		if s.noVM.Load() {
			return nil
		}
		return s.vm
	})
	s.recovery, _ = lockoutAdmin(t, t.TempDir(), s.tpm)
	if err := s.recovery.setCode("", startKeyCode); err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	s.vaults = &vaults{recovery: s.recovery, keyStart: s.k, fido: fido2.Tool{Run: func(ctx context.Context, _ string, _ []string, _, input []byte) ([]byte, []byte, error) {
		if s.blocks.Load() {
			<-ctx.Done()
			return nil, nil, ctx.Err()
		}
		if !s.right.Load() {
			return nil, []byte("FIDO_ERR_NO_CREDENTIALS"), errors.New("exit status 1")
		}
		// Touched, under its code: the challenge signed, as fido2-assert.
		lines := strings.Split(string(input), "\n")
		cdh, _ := base64.StdEncoding.DecodeString(lines[0])
		rp := sha256.Sum256([]byte(lines[1]))
		data := append(rp[:], 0x05, 0, 0, 0, 1)
		digest := sha256.Sum256(append(slices.Clone(data), cdh...))
		sig, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
		out := []string{lines[0], lines[1], base64.StdEncoding.EncodeToString(append([]byte{0x58, byte(len(data))}, data...)), base64.StdEncoding.EncodeToString(sig)}
		return []byte(strings.Join(out, "\n") + "\n"), nil, err
	}}}
	s.vaults.holdKey = func() (string, func(), error) {
		if !s.plugged.Load() {
			return "", nil, usbvm.ErrNoSecurityKey
		}
		return "/dev/hidraw3", func() {}, nil
	}
	a := s.recovery.administrator
	a.RequireKey(func() bool { return true }, s.vaults.proveAdminKey)
	if err := a.AddKey(startKeyCode, func() (admin.SecurityKey, error) {
		return admin.SecurityKey{Credential: []byte("k1"), Public: public}, nil
	}); err != nil {
		t.Fatal(err)
	}
	a.Lock()
	s.tpm.waiting, s.tpm.failures = true, 10
	s.call = withAdminKeyStart(func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := &agentv1.Response{Admin: &agentv1.AdminState{}}
		if r.Action == agentv1.Action_ACTION_RESET_TPM_LOCKOUT {
			if err := s.vaults.ResetTPM(ctx, r.AdminCode, adminKeyPIN(r)); err != nil {
				response.Error = err.Error()
			}
		}
		return response
	}, s.k)
	return s
}

func (s *startKey) reset(code, pin string) *agentv1.Response {
	return s.call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_RESET_TPM_LOCKOUT, AdminCode: code, AdminKeyCode: pin})
}

const (
	keyWaitNone     = agentv1.AdminKeyWait_ADMIN_KEY_WAIT_UNSPECIFIED
	keyWaitStarting = agentv1.AdminKeyWait_ADMIN_KEY_WAIT_STARTING
	keyWaitReady    = agentv1.AdminKeyWait_ADMIN_KEY_WAIT_READY
	keyWaitFailed   = agentv1.AdminKeyWait_ADMIN_KEY_WAIT_FAILED
)

// The right administrator code alone asks the security key; a wrong one
// never, and ends the wait of before. A key missing or another keeps the
// wait, the administrator trying again; given up, it ends.
func TestAdminKeyAsked(t *testing.T) {
	s := newStartKey(t)
	if r := s.reset("not the code", ""); r.Error != admin.ErrWrong.Error() || r.Admin.KeyWait != keyWaitNone || s.k.rounds != 0 {
		t.Fatalf("wrong code: %v", r)
	}
	if r := s.reset(startKeyCode, ""); r.Error != errAdminKeyPIN.Error() || r.Admin.KeyWait != keyWaitStarting {
		t.Fatalf("right code: %v", r)
	}
	if r := s.reset(startKeyCode, "1234"); r.Error != usbvm.ErrNoSecurityKey.Error() || r.Admin.KeyWait != keyWaitStarting || !s.tpm.waiting {
		t.Fatalf("no key: %v", r)
	}
	s.plugged.Store(true)
	if r := s.reset(startKeyCode, "1234"); r.Error == "" || r.Admin.KeyWait != keyWaitStarting || !s.tpm.waiting {
		t.Fatalf("another key: %v", r)
	}
	// An action that has nothing to do with it leaves it, giving up ends it.
	if r := s.call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}); r.Admin.KeyWait != keyWaitStarting {
		t.Fatalf("read: %v", r)
	}
	if r := s.call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_CANCEL_ADMIN_KEY}); r.Admin.KeyWait != keyWaitNone {
		t.Fatalf("given up: %v", r)
	}
	s.reset(startKeyCode, "")
	if r := s.reset("not the code", ""); r.Admin.KeyWait != keyWaitNone {
		t.Fatalf("wrong code after: %v", r)
	}
	// The person goes on without it.
	s.reset(startKeyCode, "")
	if r := s.call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_OPEN_VAULT}); r.Admin.KeyWait != keyWaitNone {
		t.Fatalf("opened: %v", r)
	}
}

// Code then key: done, the wait ends.
func TestAdminKeyStartDone(t *testing.T) {
	s := newStartKey(t)
	s.plugged.Store(true)
	s.right.Store(true)
	if r := s.reset(startKeyCode, ""); r.GetAdmin().GetKeyWait() != keyWaitStarting {
		t.Fatalf("asked: %v", r)
	}
	if r := s.reset(startKeyCode, "1234"); r.Error != "" || s.tpm.waiting || r.GetAdmin().GetKeyWait() != keyWaitNone {
		t.Fatalf("done: %v", r)
	}
}

// Without a USB VM, its failure is said; held by the computer, the key is
// read at once; a space open, nothing is waited for.
func TestAdminKeyStartWhere(t *testing.T) {
	s := newStartKey(t)
	s.noVM.Store(true)
	if r := s.reset(startKeyCode, "1234"); r.Admin.KeyWait != keyWaitFailed || r.Error == "" || !s.tpm.waiting {
		t.Fatalf("no VM: %v", r)
	}
	s.computer.Store(true)
	if r := s.reset(startKeyCode, ""); r.Admin.KeyWait != keyWaitReady {
		t.Fatalf("held by the computer: %v", r)
	}
	s.k.drop(0)
	s.open.Store(true)
	if r := s.reset(startKeyCode, ""); r.Error != errAdminKeyPIN.Error() || r.Admin.KeyWait != keyWaitNone {
		t.Fatalf("open: %v", r)
	}
}

// Left alone, the wait ends by itself, from the last right code.
func TestAdminKeyStartExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := newAdminKeyStart(func() bool { return true }, func() {})
		k.reach(func() holders.Holder { return holders.VM }, func() *usbvm.Manager { return nil })
		k.ask()
		time.Sleep(adminKeyWait - time.Second)
		k.ask()
		time.Sleep(adminKeyWait - time.Second)
		if !k.waiting() {
			t.Fatal("ended before its time")
		}
		time.Sleep(2 * time.Second)
		if k.waiting() {
			t.Fatal("still waited for")
		}
	})
}

// Giving up ends the touch waited for, without holding anything back.
func TestAdminKeyGiveUpWhileTouching(t *testing.T) {
	s := newStartKey(t)
	s.plugged.Store(true)
	s.blocks.Store(true)
	done := make(chan *agentv1.Response)
	go func() { done <- s.reset(startKeyCode, "1234") }()
	for range 5000 {
		s.k.mu.Lock()
		touching := s.k.cancel != nil
		s.k.mu.Unlock()
		if touching {
			break
		}
		time.Sleep(time.Millisecond)
	}
	s.call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_CANCEL_ADMIN_KEY})
	select {
	case r := <-done:
		if r.Error == "" || r.Admin.KeyWait != keyWaitNone || !s.tpm.waiting {
			t.Fatalf("given up: %v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for the touch")
	}
}

// Recovering with the key of the person: that of the administrator goes
// first, never taken for hers.
func TestWaitPersonKey(t *testing.T) {
	s := newStartKey(t)
	s.k.ask()
	steps := [][]string{{"admin"}, {"admin again, named anew"}, {}, {"a", "b"}, {"person"}}
	i := 0
	s.vaults.keyPresence = func() ([]string, <-chan struct{}) {
		if s.k.state() != agentv1.AdminKeyWait_ADMIN_KEY_WAIT_PERSON {
			t.Error("not said")
		}
		changed := make(chan struct{})
		close(changed)
		i++
		return steps[i-1], changed
	}
	if err := s.vaults.waitPersonKey(context.Background()); err != nil || i != len(steps) || s.k.state() != keyWaitStarting {
		t.Fatalf("%v after %d", err, i)
	}
	ctx, cancel := context.WithTimeout(context.Background(), personKeyLeft)
	defer cancel()
	s.vaults.keyPresence = func() ([]string, <-chan struct{}) { return []string{"admin"}, nil }
	if err := s.vaults.waitPersonKey(ctx); err != errPersonKeyWait {
		t.Fatalf("not changed: %v", err)
	}
}
