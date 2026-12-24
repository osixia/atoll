package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/osixia/atoll/contracts/policy"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/fido2"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// fakeSecurityKey answers as fido2-tools would for one security key: its code, its
// credentials, each a seed of its hmac-secret, and the wrong codes left.
type fakeSecurityKey struct {
	pin     string
	creds   map[string][]byte
	left    int
	touched bool
	held    int
}

func (k *fakeSecurityKey) run(_ context.Context, name string, args []string, stdin, input []byte) ([]byte, []byte, error) {
	failed := func(what string) ([]byte, []byte, error) {
		return nil, []byte(name + ": " + what), errors.New("exit status 1")
	}
	lines := strings.Split(strings.TrimRight(string(input), "\n"), "\n")
	typed := strings.Split(string(stdin), "\n")
	checkPIN := func() bool {
		if typed[0] == k.pin {
			k.left = 8
			return true
		}
		k.left--
		return false
	}
	switch {
	case name == "fido2-token" && args[0] == "-I":
		opt := "noclientPin"
		if k.pin != "" {
			opt = "clientPin"
		}
		return []byte("options: rk, up, " + opt + "\n"), nil, nil
	case name == "fido2-token" && args[0] == "-S":
		k.pin, k.left = typed[0], 8
		return nil, nil, nil
	case name == "fido2-token" && args[0] == "-C":
		if !checkPIN() {
			return failed("fido_dev_set_pin: FIDO_ERR_PIN_INVALID")
		}
		k.pin = typed[1]
		return nil, nil, nil
	case name == "fido2-cred":
		if !k.touched {
			return failed("fido_dev_make_cred: FIDO_ERR_ACTION_TIMEOUT")
		}
		id := fmt.Sprintf("cred-%d", len(k.creds))
		k.creds[id] = []byte(id + "-seed")
		return []byte("cdh\n" + lines[1] + "\npacked\nauth\n" + base64.StdEncoding.EncodeToString([]byte(id)) + "\nsig\n"), nil, nil
	case name == "fido2-assert":
		if k.left <= 0 {
			return failed("fido_dev_get_assert: FIDO_ERR_PIN_BLOCKED")
		}
		if !checkPIN() {
			return failed("fido_dev_get_assert: FIDO_ERR_PIN_INVALID")
		}
		id, _ := base64.StdEncoding.DecodeString(lines[2])
		seed, ok := k.creds[string(id)]
		if !ok {
			return failed("fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS")
		}
		salt, _ := base64.StdEncoding.DecodeString(lines[3])
		m := hmac.New(sha256.New, seed)
		m.Write(salt)
		return []byte("cdh\n" + lines[1] + "\nauth\nsig\n" + base64.StdEncoding.EncodeToString(m.Sum(nil)) + "\n"), nil, nil
	}
	return failed("unexpected " + strings.Join(args, " "))
}

// keyVaults is pinVaults with a security key plugged in.
func keyVaults(t *testing.T) (*vaults, *fakeSecurityKey, *string) {
	v, _, given := pinVaults(t)
	key := &fakeSecurityKey{creds: map[string][]byte{}, touched: true}
	v.keys = openKeys(filepath.Join(t.TempDir(), "vault-keys.json"))
	v.fido = fido2.Tool{Run: key.run}
	v.holdKey = func() (string, func(), error) {
		key.held++
		return "/dev/hidraw9", func() { key.held-- }, nil
	}
	fido2Available = func() bool { return true }
	t.Cleanup(func() { fido2Available = fido2.Available })
	call := v.call
	v.call = func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error) {
		if r.Operation == vaultv1.Operation_OPERATION_CHANGE {
			*given = string(r.NewSecret)
		}
		return call(ctx, r)
	}
	return v, key, given
}

func TestVaultKey(t *testing.T) {
	v, key, given := keyVaults(t)
	ctx := context.Background()
	if !v.State(ctx).KeyOffered {
		t.Fatal("key not offered")
	}
	v.RecoveryCode()
	if err := v.Create(ctx, "123", true); !errors.Is(err, errKeyPINForm) {
		t.Fatalf("a code of 3 characters: %v", err)
	}
	if err := v.Create(ctx, "1234", true); err != nil {
		t.Fatal(err)
	}
	// The key had no code: it got the one chosen.
	if key.pin != "1234" || !v.keys.Has("p1") || v.pins.Has("p1") || len(*given) != 64 || key.held != 0 {
		t.Fatalf("pin %q, key %v, PIN %v, given %q, held %d", key.pin, v.keys.Has("p1"), v.pins.Has("p1"), *given, key.held)
	}
	if !v.State(ctx).Key {
		t.Fatal("the state does not say the vault opens by the key")
	}
	value := *given
	v.Close(ctx)
	if err := v.Open(ctx, "9999"); !errors.Is(err, errVaultWrong) || v.refused != 1 {
		t.Fatalf("wrong code: %v, %d", err, v.refused)
	}
	key.touched = false
	if err := v.Open(ctx, "1234"); err != nil || v.refused != 0 {
		t.Fatalf("right code: %v", err)
	}
	// The code of the key changed, the vault untouched.
	if err := v.Change(ctx, "1234", "56789", true); err != nil || key.pin != "56789" || *given != value {
		t.Fatalf("change of the code of the key: %v %q", err, key.pin)
	}
	v.Close(ctx)
	if err := v.Open(ctx, "56789"); err != nil {
		t.Fatalf("new code: %v", err)
	}
	// Back to a PIN: the key forgotten.
	if err := v.Change(ctx, "56789", "4242", false); err != nil || v.keys.Has("p1") || !v.pins.Has("p1") {
		t.Fatalf("to a PIN: %v", err)
	}
	v.Close(ctx)
	if err := v.Open(ctx, "4242"); err != nil {
		t.Fatalf("PIN: %v", err)
	}
}

func TestVaultKeyOther(t *testing.T) {
	v, key, _ := keyVaults(t)
	ctx := context.Background()
	key.pin, key.left = "0000", 8
	v.RecoveryCode()
	if err := v.Create(ctx, "1234", true); !errors.Is(err, errKeyWrongPIN) || v.keys.Has("p1") {
		t.Fatalf("a code that is not that of the key: %v", err)
	}
	if err := v.Create(ctx, "0000", true); err != nil {
		t.Fatal(err)
	}
	v.Close(ctx)
	key.creds = map[string][]byte{}
	if err := v.Open(ctx, "0000"); !errors.Is(err, errKeyOther) {
		t.Fatalf("another key: %v", err)
	}
	key.left = 0
	if err := v.Open(ctx, "0000"); !errors.Is(err, errKeyBlocked) {
		t.Fatalf("blocked key: %v", err)
	}
	v.holdKey = nil
	if err := v.Create(ctx, "0000", true); !errors.Is(err, errKeyNotOffered) {
		t.Fatalf("without a USB VM: %v", err)
	}
}

// TestVaultKeyCheck: the screen learns that a key is plugged in and read,
// then whether it has a code, read once until the devices change.
func TestVaultKeyCheck(t *testing.T) {
	v, key, _ := keyVaults(t)
	ctx := context.Background()
	var mu sync.Mutex
	var ids []string
	plugs, changed := 0, make(chan struct{})
	v.keyPresence = func() ([]string, <-chan struct{}) {
		mu.Lock()
		defer mu.Unlock()
		return ids, changed
	}
	// Each plug names its keys anew.
	plug := func(count int) {
		mu.Lock()
		defer mu.Unlock()
		plugs++
		ids = nil
		for i := range count {
			ids = append(ids, fmt.Sprintf("key-%d-%d", plugs, i))
		}
		close(changed)
		changed = make(chan struct{})
	}
	check, err := v.CheckKey(ctx, nil)
	if err != nil || check.Plugged != agentv1.SecurityKeyCheck_PLUGGED_NONE {
		t.Fatalf("none: %v %v", check, err)
	}
	seen := check
	go plug(1)
	check, err = v.CheckKey(ctx, seen)
	if err != nil || check.Plugged != agentv1.SecurityKeyCheck_PLUGGED_ONE || !check.Reading {
		t.Fatalf("being read: %v %v", check, err)
	}
	// Then what was read, the screen waiting with what it saw.
	check, err = v.CheckKey(ctx, check)
	if err != nil || check.Plugged != agentv1.SecurityKeyCheck_PLUGGED_ONE || check.Reading || check.HasCode || check.Error != "" || key.held != 0 {
		t.Fatalf("one without code: %v %v, held %d", check, err, key.held)
	}
	// Read once: the key gets a code meanwhile, the answer is kept.
	key.pin = "0000"
	if again, _ := v.CheckKey(ctx, nil); again.HasCode || again.Reading {
		t.Fatal("read again without a change")
	}
	plug(1)
	reading, _ := v.CheckKey(ctx, nil)
	if again, _ := v.CheckKey(ctx, reading); !reading.Reading || !again.HasCode {
		t.Fatal("not read again after a change")
	}
	// A key that cannot be taken: its failure said, taken again once per
	// call, not in a loop: by the second call too when the first failure
	// is already known.
	hold, holds := v.holdKey, atomic.Int32{}
	v.holdKey = func() (string, func(), error) { holds.Add(1); return "", nil, errors.New("pris") }
	plug(1)
	reading, _ = v.CheckKey(ctx, nil)
	failed, _ := v.CheckKey(ctx, reading)
	if failed.Error == "" || failed.Reading {
		t.Fatalf("not taken: %v", failed)
	}
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	again, _ := v.CheckKey(short, failed)
	cancel()
	if !proto.Equal(again, failed) || holds.Load() < 2 || holds.Load() > 3 {
		t.Fatalf("taken again: %v, %d holds", again, holds.Load())
	}
	v.holdKey = hold
	plug(2)
	if check, _ := v.CheckKey(ctx, nil); check.Plugged != agentv1.SecurityKeyCheck_PLUGGED_SEVERAL {
		t.Fatalf("several: %v", check)
	}
	v.holdKey = nil
	if _, err := v.CheckKey(ctx, nil); !errors.Is(err, errKeyNotOffered) {
		t.Fatalf("not offered: %v", err)
	}
}

// The policy imposes the security key: no other code, none where the key
// cannot serve; the code given to a key without one has the fewest
// characters of a PIN, a key that has its own keeping it (ARCHITECTURE.md
// 6.0.1).
func TestVaultKeyRequired(t *testing.T) {
	v, key, _ := keyVaults(t)
	ctx := context.Background()
	applies := policy.Policy{SecurityKey: &policy.Setting[bool]{Value: true, Imposed: true}, PINMin: &policy.Setting[int]{Value: 6}}
	v.policy = func() policy.Policy { return applies }
	if s := v.State(ctx); !s.KeyRequired || s.MinKeyCode != 6 {
		t.Fatalf("state: required %v, minimum %d", s.KeyRequired, s.MinKeyCode)
	}
	v.RecoveryCode()
	if err := v.Create(ctx, "a long enough code", false); !errors.Is(err, errKeyRequired) {
		t.Fatalf("a code with the key imposed: %v", err)
	}
	if err := v.Create(ctx, "1234", true); err == nil || key.pin != "" {
		t.Fatalf("a short code given to the key: %v, pin %q", err, key.pin)
	}
	key.pin, key.left = "1234", 8
	if err := v.Create(ctx, "1234", true); err != nil {
		t.Fatalf("the code the key has: %v", err)
	}
	fido2Available = func() bool { return false }
	if _, err := v.newMode(true, false); !errors.Is(err, errKeyRequiredHere) {
		t.Fatalf("the key imposed where it cannot serve: %v", err)
	}
}

func TestVaultKeyRequiredBy(t *testing.T) {
	v, _, _ := keyVaults(t)
	mdm := &policy.MDMLayer[policy.Policy]{Document: policy.Policy{SecurityKey: &policy.Setting[bool]{Value: true}}, Locks: map[string]policy.Lock{}}
	var local policy.Policy
	v.policy = func() policy.Policy { return policy.ResolvePolicy(local, mdm) }
	if s := v.State(context.Background()); s.KeyRequired || s.KeyRequiredBy != "" {
		t.Fatal("a proposal became mandatory")
	}
	check := func(by string) {
		t.Helper()
		if s := v.State(context.Background()); !s.KeyRequired || s.KeyRequiredBy != by {
			t.Fatalf("required=%v by=%q", s.KeyRequired, s.KeyRequiredBy)
		}
		for _, available := range []bool{true, false} {
			fido2Available = func() bool { return available }
			want := errKeyRequired
			if !available {
				want = errKeyRequiredHere
			}
			if _, err := v.newMode(false, false); !errors.Is(err, want) || !strings.Contains(err.Error(), by) {
				t.Fatalf("expected refusal %q, got %v", by, err)
			}
		}
	}
	mdm.Locks["securityKey"] = policy.LockPerson
	check(policy.SetByOrganization)
	local.SecurityKey = &policy.Setting[bool]{Value: true, Imposed: true}
	check(policy.SetByAdministrator)
	mdm.Locks["securityKey"] = policy.LockAll
	check(policy.SetByOrganization)
}

// TestVaultKeyElsewhere: a key on a socket the computer keeps is not used,
// and the screen says to plug it in elsewhere, as soon as it is plugged in.
func TestVaultKeyElsewhere(t *testing.T) {
	v, _, _ := keyVaults(t)
	ctx := context.Background()
	v.keyPresence = func() ([]string, <-chan struct{}) { return nil, nil }
	var mu sync.Mutex
	elsewhere, changed := false, make(chan struct{})
	v.keyElsewhere = func() (bool, <-chan struct{}) {
		mu.Lock()
		defer mu.Unlock()
		return elsewhere, changed
	}
	check, err := v.CheckKey(ctx, nil)
	if err != nil || check.Plugged != agentv1.SecurityKeyCheck_PLUGGED_NONE || check.Error != "" {
		t.Fatalf("none: %v %v", check, err)
	}
	go func() {
		mu.Lock()
		defer mu.Unlock()
		elsewhere = true
		close(changed)
		changed = make(chan struct{})
	}()
	check, err = v.CheckKey(ctx, check)
	if err != nil || check.Plugged != agentv1.SecurityKeyCheck_PLUGGED_NONE || check.Error != errKeyElsewhere.Error() {
		t.Fatalf("elsewhere: %v %v", check, err)
	}
}
