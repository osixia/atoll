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
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/fido2"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

const (
	sessionCode = "the code!"
	sessionPIN  = "4321"
)

// sessionKey is a computer in its session, with the keys of the
// administrator, played by a fake of fido2-tools: plugged is the one in,
// empty without; refuse the error its next proof or registration gives.
type sessionKey struct {
	t        *testing.T
	required atomic.Bool
	plugged  atomic.Pointer[string]
	refuse   atomic.Pointer[string]
	// waits: the key waits for a touch until the end of the gesture, told
	// on waiting.
	waits   atomic.Bool
	waiting chan struct{}
	private map[string]*ecdsa.PrivateKey
	admin   *admin.Admin
	vaults  *vaults
	call    func(context.Context, *agentv1.Request) *agentv1.Response
}

func (s *sessionKey) plug(name string) { s.plugged.Store(&name) }
func (s *sessionKey) fail(err string)  { s.refuse.Store(&err) }

func (s *sessionKey) run(ctx context.Context, name string, args []string, stdin, input []byte) ([]byte, []byte, error) {
	failed := errors.New("exit status 1")
	plugged := *s.plugged.Load()
	switch {
	case name == "fido2-token":
		return []byte("options: rk, up, clientPin\npin retries: 5\n"), nil, nil
	case slices.Contains(args, "up=false"):
		lines := strings.Split(string(input), "\n")
		if id, _ := base64.StdEncoding.DecodeString(lines[2]); string(id) != plugged {
			return nil, []byte("FIDO_ERR_NO_CREDENTIALS"), failed
		}
		return nil, nil, nil
	}
	if s.waits.Load() {
		s.waiting <- struct{}{}
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	if e := *s.refuse.Load(); e != "" {
		return nil, []byte(e), failed
	}
	if string(stdin) != sessionPIN+"\n" {
		return nil, []byte("FIDO_ERR_PIN_INVALID"), failed
	}
	if name != "fido2-assert" {
		return nil, []byte("FIDO_ERR_OPERATION_DENIED"), failed
	}
	lines := strings.Split(string(input), "\n")
	if id, _ := base64.StdEncoding.DecodeString(lines[2]); string(id) != plugged {
		return nil, []byte("FIDO_ERR_NO_CREDENTIALS"), failed
	}
	cdh, _ := base64.StdEncoding.DecodeString(lines[0])
	rp := sha256.Sum256([]byte(lines[1]))
	data := append(rp[:], 0x05, 0, 0, 0, 1)
	digest := sha256.Sum256(append(slices.Clone(data), cdh...))
	sig, err := ecdsa.SignASN1(rand.Reader, s.private[plugged], digest[:])
	out := []string{lines[0], lines[1], base64.StdEncoding.EncodeToString(append([]byte{0x58, byte(len(data))}, data...)), base64.StdEncoding.EncodeToString(sig)}
	return []byte(strings.Join(out, "\n") + "\n"), nil, err
}

func newSessionKey(t *testing.T) *sessionKey {
	t.Helper()
	fido2Available = func() bool { return true }
	t.Cleanup(func() { fido2Available = fido2.Available })
	s := &sessionKey{t: t, waiting: make(chan struct{}, 1), private: map[string]*ecdsa.PrivateKey{}}
	s.plug("")
	s.fail("")
	recovery, _ := lockoutAdmin(t, t.TempDir(), &fakeLockout{})
	s.admin = recovery.administrator
	if err := recovery.setCode("", sessionCode); err != nil {
		t.Fatal(err)
	}
	s.vaults = &vaults{recovery: recovery, policy: func() policy.Policy { return policy.Policy{} }, fido: fido2.Tool{Run: s.run}}
	s.vaults.holdKey = func() (string, func(), error) {
		if *s.plugged.Load() == "" {
			return "", nil, usbvm.ErrNoSecurityKey
		}
		return "/dev/hidraw3", func() {}, nil
	}
	s.admin.RequireKey(s.required.Load, s.vaults.proveAdminKey)
	snapshot := func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }
	// The registration by the fake: the credential is the name of the key.
	register := func(ctx context.Context, pin string, known []admin.SecurityKey) (admin.SecurityKey, error) {
		if _, err := s.vaults.registerAdminKey(ctx, pin, known); err != errAdminKeyTouch {
			return admin.SecurityKey{}, err
		}
		name := *s.plugged.Load()
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return admin.SecurityKey{}, err
		}
		public, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
		s.private[name] = private
		return admin.SecurityKey{Credential: []byte(name), Public: public}, err
	}
	s.call = withAdminKeyGestures(withAdminKeys(withAdmin(snapshot, s.admin), s.admin, register), s.vaults)
	return s
}

func (s *sessionKey) ask(r *agentv1.Request) *agentv1.Response {
	s.t.Helper()
	return s.call(context.Background(), r)
}
func (s *sessionKey) unlock(code, pin string) *agentv1.Response {
	s.t.Helper()
	return s.ask(&agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: code, AdminKeyCode: pin})
}
func (s *sessionKey) add(code, pin string) *agentv1.Response {
	s.t.Helper()
	return s.ask(&agentv1.Request{Action: agentv1.Action_ACTION_ADD_ADMIN_KEY, AdminCode: code, AdminKeyCode: pin})
}

// The first key of a computer that requires one is registered by the
// administrator code, asked alone first; a second in the mode, never the same
// one again; the last does not go while the rule holds.
func TestAdminKeysRegisteredInSession(t *testing.T) {
	s := newSessionKey(t)
	s.admin.Lock()
	// Not required, the mode closed: refused, whatever the code.
	if r := s.add(sessionCode, sessionPIN); r.Error != admin.ErrNeedsOn.Error() || r.AdminKeyNeeded {
		t.Fatalf("mode closed: %q", r.Error)
	}
	s.required.Store(true)
	if r := s.ask(&agentv1.Request{}); !r.Admin.KeyAsked || !r.Admin.KeyRequired || !r.Admin.KeyOffered || r.Admin.Open {
		t.Fatalf("required, none registered: %v", r.Admin)
	}
	// The mode does not open by the code: no key to ask.
	if r := s.unlock(sessionCode, ""); r.Error != admin.ErrKeyMissing.Error() || r.AdminKeyNeeded {
		t.Fatalf("no key registered: %q", r.Error)
	}
	// A wrong code says no more than before.
	if r := s.add("not the code", ""); r.Error != admin.ErrWrong.Error() || r.AdminKeyNeeded {
		t.Fatalf("wrong code: %q %v", r.Error, r.AdminKeyNeeded)
	}
	if r := s.add(sessionCode, ""); r.Error == "" || !r.AdminKeyNeeded || r.Admin.Open {
		t.Fatalf("right code alone: %q %v", r.Error, r.AdminKeyNeeded)
	}
	if r := s.add(sessionCode, sessionPIN); r.Error != usbvm.ErrNoSecurityKey.Error() || !r.AdminKeyNeeded {
		t.Fatalf("no key plugged in: %q", r.Error)
	}
	s.plug("one")
	if r := s.add(sessionCode, "0000"); !strings.Contains(r.Error, "Encore 5 essais") || !r.AdminKeyNeeded {
		t.Fatalf("wrong code of the key: %q", r.Error)
	}
	s.fail("FIDO_ERR_PIN_BLOCKED")
	if r := s.add(sessionCode, sessionPIN); r.Error != errKeyBlockedNew.Error() {
		t.Fatalf("blocked key: %q", r.Error)
	}
	s.fail("")
	r := s.add(sessionCode, sessionPIN)
	if r.Error != "" || r.AdminKeyNeeded || !r.Admin.Open || len(r.Admin.Keys) != 1 || r.Admin.Keys[0].Added == 0 {
		t.Fatalf("first key: %q %v", r.Error, r.Admin)
	}
	// In the mode, no code; the same key is not a second one.
	if r := s.add("", sessionPIN); r.Error != admin.ErrKeyKnown.Error() || len(r.Admin.Keys) != 1 {
		t.Fatalf("same key: %q", r.Error)
	}
	remove := func(id string) *agentv1.Response {
		return s.ask(&agentv1.Request{Action: agentv1.Action_ACTION_REMOVE_ADMIN_KEY, Id: id})
	}
	first := r.Admin.Keys[0].Id
	if r := remove(first); r.Error != admin.ErrKeyKept.Error() {
		t.Fatalf("last key removed: %q", r.Error)
	}
	s.plug("two")
	if r := s.add("", sessionPIN); r.Error != "" || len(r.Admin.Keys) != 2 {
		t.Fatalf("second key: %q", r.Error)
	}
	// Opened by the second: said, and the first, lost, goes.
	s.admin.Lock()
	if r := remove(first); r.Error != admin.ErrNeedsOn.Error() {
		t.Fatalf("removed outside the mode: %q", r.Error)
	}
	r = s.unlock(sessionCode, sessionPIN)
	if r.Error != "" || !r.Admin.Open || r.Admin.Keys[0].Opened || !r.Admin.Keys[1].Opened {
		t.Fatalf("opened by the second: %q %v", r.Error, r.Admin)
	}
	if r := remove(first); r.Error != "" || len(r.Admin.Keys) != 1 {
		t.Fatalf("first removed: %q", r.Error)
	}
}

// The mode opens by the code, then by the code and the key: what fails of
// the key is told apart from the code.
func TestAdminUnlockAsksKeyInSession(t *testing.T) {
	s := newSessionKey(t)
	s.plug("one")
	if r := s.add("", sessionPIN); r.Error != "" {
		t.Fatal(r.Error)
	}
	s.admin.Lock()
	// Not required: the code alone.
	if r := s.unlock(sessionCode, ""); r.Error != "" || r.AdminKeyNeeded || !r.Admin.Open {
		t.Fatalf("code alone: %q", r.Error)
	}
	s.admin.Lock()
	s.required.Store(true)
	if r := s.unlock("not the code", sessionPIN); r.Error != admin.ErrWrong.Error() || r.AdminKeyNeeded {
		t.Fatalf("wrong code: %q %v", r.Error, r.AdminKeyNeeded)
	}
	for _, c := range []struct{ name, plug, fail, pin, want string }{
		{"no code of the key yet", "one", "", "", errAdminKeyPIN.Error()},
		{"no key", "", "", sessionPIN, usbvm.ErrNoSecurityKey.Error()},
		{"another key", "two", "", sessionPIN, errAdminKeyOther.Error()},
		{"wrong code of the key", "one", "", "0000", adminKeyTries(5).Error()},
		{"plugged in again", "one", "FIDO_ERR_PIN_AUTH_BLOCKED", sessionPIN, errKeyReplug.Error()},
		{"blocked", "one", "FIDO_ERR_PIN_BLOCKED", sessionPIN, errAdminKeyBlocked.Error()},
		{"not touched", "one", "FIDO_ERR_ACTION_TIMEOUT", sessionPIN, errAdminKeyTouch.Error()},
	} {
		s.plug(c.plug)
		s.fail(c.fail)
		if r := s.unlock(sessionCode, c.pin); r.Error != c.want || !r.AdminKeyNeeded || r.Admin.Open {
			t.Errorf("%s: %q, needed %v, open %v", c.name, r.Error, r.AdminKeyNeeded, r.Admin.Open)
		}
	}
	s.plug("one")
	s.fail("")
	if r := s.unlock(sessionCode, sessionPIN); r.Error != "" || r.AdminKeyNeeded || !r.Admin.Open || !r.Admin.Keys[0].Opened {
		t.Fatalf("code and key: %q", r.Error)
	}
}

// Given up, the touch waited for ends at once and opens nothing; a request
// that came before asks no key either.
func TestAdminKeyGivenUpInSession(t *testing.T) {
	s := newSessionKey(t)
	s.plug("one")
	if r := s.add("", sessionPIN); r.Error != "" {
		t.Fatal(r.Error)
	}
	s.admin.Lock()
	s.required.Store(true)
	s.waits.Store(true)
	done := make(chan *agentv1.Response, 1)
	go func() { done <- s.unlock(sessionCode, sessionPIN) }()
	<-s.waiting
	s.ask(&agentv1.Request{Action: agentv1.Action_ACTION_CANCEL_ADMIN_KEY})
	select {
	case r := <-done:
		if r.Error == "" || r.Admin.Open {
			t.Fatalf("opened though given up: %v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting for the touch")
	}
	before := &adminKeyRequest{}
	before.givenUp, _ = s.vaults.keyGestures.state()
	s.vaults.keyGestures.giveUp()
	ctx, end := s.vaults.keyGestures.during(context.WithValue(context.Background(), adminKeyRequestKey{}, before))
	defer end()
	if ctx.Err() == nil {
		t.Fatal("a proof begins after it was given up")
	}
}

// The key of the person asked in place of that of the administrator is told
// in the session too, the computer locked.
func TestPersonKeyWaitToldInSession(t *testing.T) {
	s := newSessionKey(t)
	told := 0
	s.vaults.keyGestures.changed = func() { told++ }
	s.vaults.keyGestures.forPerson(true)
	if r := s.ask(&agentv1.Request{}); r.Admin.KeyWait != agentv1.AdminKeyWait_ADMIN_KEY_WAIT_PERSON || told != 1 {
		t.Fatalf("not told: %v %d", r.Admin, told)
	}
	s.vaults.keyGestures.forPerson(false)
	if r := s.ask(&agentv1.Request{}); r.Admin.KeyWait != agentv1.AdminKeyWait_ADMIN_KEY_WAIT_UNSPECIFIED {
		t.Fatalf("still told: %v", r.Admin)
	}
}

// What reads the keys down, the screen that waits for one says it.
func TestCheckKeySaysReaderDown(t *testing.T) {
	s := newSessionKey(t)
	var down atomic.Bool
	s.vaults.keyPresence = func() ([]string, <-chan struct{}) { return nil, nil }
	s.vaults.keyDown = down.Load
	check, err := s.vaults.CheckKey(context.Background(), nil)
	if err != nil || check.Error != "" || check.Plugged != agentv1.SecurityKeyCheck_PLUGGED_NONE {
		t.Fatalf("no key: %v %v", check, err)
	}
	down.Store(true)
	if check, err = s.vaults.CheckKey(context.Background(), check); err != nil || check.Error != errKeyDown.Error() {
		t.Fatalf("reader down: %v %v", check, err)
	}
}
