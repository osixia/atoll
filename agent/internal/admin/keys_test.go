package admin

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
)

const keyCode = "une phrase assez longue"

// keyPIN is the code of the fake key; errKeyPIN its refusal of another.
const keyPIN = "4321"

var errKeyPIN = errors.New("wrong PIN")

func newKey(name string) func() (SecurityKey, error) {
	return func() (SecurityKey, error) {
		return SecurityKey{Credential: []byte(name), Public: []byte("public " + name)}, nil
	}
}

// A computer that requires a security key of the administrator: closed
// until one is registered, by the code then; then the mode opens by the
// code and a touch of a key registered, never by the code alone; the last
// key does not go while the rule holds; lifted, the code alone opens.
func TestRequiredKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var required atomic.Bool
	var touched atomic.Bool
	var asked []SecurityKey
	errNotTouched := errors.New("not touched")
	a.RequireKey(required.Load, func(_ context.Context, pin string, keys []SecurityKey) (string, error) {
		asked = keys
		if pin != keyPIN {
			return "", errKeyPIN
		}
		if !touched.Load() {
			return "", errNotTouched
		}
		return keys[0].ID(), nil
	})
	// Without a code, a key does not register.
	if err := a.AddKey("", newKey("k1")); err != ErrNoCode {
		t.Fatalf("key without code: %v", err)
	}
	required.Store(true)
	if s := a.State(); s.Open || !s.CodeRequired || !s.KeyAsked {
		t.Fatalf("key required without code: %+v", s)
	}
	if err := a.SetCode(keyCode); err != nil {
		t.Fatal(err)
	}
	// The code chosen, the mode stays closed until a key is registered.
	if s := a.State(); s.Open || !s.KeyRequired || a.Allowed() {
		t.Fatalf("code without key: %+v", s)
	}
	a.Lock()
	if err := a.Unlock(keyCode); err != ErrKeyMissing {
		t.Fatalf("unlock without key: %v", err)
	}
	// Registering the first key takes the code, and opens the mode.
	if err := a.AddKey("faux code tout à fait", newKey("k1")); err != ErrWrong {
		t.Fatalf("first key, wrong code: %v", err)
	}
	if err := a.AddKey(keyCode, newKey("k1")); err != nil {
		t.Fatal(err)
	}
	if s := a.State(); !s.Open || s.KeyRequired || len(s.Keys) != 1 {
		t.Fatalf("first key: %+v", s)
	}
	// A second one, in the mode, without the code.
	if err := a.AddKey("", newKey("k2")); err != nil {
		t.Fatal(err)
	}
	if err := a.AddKey("", newKey("k2")); err != ErrKeyKnown {
		t.Fatalf("same key: %v", err)
	}
	// Closed, the code alone no longer opens: the touch is asked.
	a.Lock()
	if err := a.AddKey(keyCode, newKey("k3")); err != ErrNeedsOn {
		t.Fatalf("key by code while keys exist: %v", err)
	}
	if err := a.UnlockContext(context.Background(), keyCode, keyPIN); err != errNotTouched || a.Allowed() {
		t.Fatalf("not touched: %v %v", err, a.Allowed())
	}
	touched.Store(true)
	if err := a.UnlockContext(context.Background(), "faux code tout à fait", keyPIN); err != ErrWrong || a.Allowed() {
		t.Fatalf("wrong code: %v", err)
	}
	// Touched, without the code of the key: refused.
	if err := a.Unlock(keyCode); err != errKeyPIN || a.Allowed() {
		t.Fatalf("without the code of the key: %v", err)
	}
	if err := a.UnlockContext(context.Background(), keyCode, keyPIN); err != nil || !a.Allowed() || len(asked) != 2 {
		t.Fatalf("code and key: %v %v %d", err, a.Allowed(), len(asked))
	}
	// Kept in the file: read again, the keys stay.
	b, err := Open(path)
	if err != nil || len(b.State().Keys) != 2 {
		t.Fatalf("reopened: %v %+v", err, b.State())
	}
	// The last key does not go while required.
	ids := a.State().Keys
	if err := a.RemoveKey(ids[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := a.RemoveKey(ids[1].ID); err != ErrKeyKept {
		t.Fatalf("last key: %v", err)
	}
	if err := a.RemoveKey("inconnue"); err != ErrNoKey {
		t.Fatalf("unknown key: %v", err)
	}
	// Nor the code.
	if err := a.ChangeCode(keyCode, "", false); err != ErrCodeRequired {
		t.Fatalf("code removal: %v", err)
	}
	// A change of the code keeps the keys.
	if err := a.ChangeCode(keyCode, "une autre phrase longue", false); err != nil || len(a.State().Keys) != 1 {
		t.Fatalf("change: %v %+v", err, a.State())
	}
	// Lifted, the code alone opens, the keys kept.
	required.Store(false)
	touched.Store(false)
	a.Lock()
	if err := a.Unlock("une autre phrase longue"); err != nil || !a.Allowed() {
		t.Fatalf("lifted: %v", err)
	}
	if err := a.RemoveKey(ids[1].ID); err != nil {
		t.Fatalf("last key once lifted: %v", err)
	}
}

// The keys go with the code removed.
func TestKeysGoWithTheCode(t *testing.T) {
	a, err := Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCode(keyCode); err != nil {
		t.Fatal(err)
	}
	if err := a.AddKey("", newKey("k1")); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeCode(keyCode, "", false); err != nil {
		t.Fatal(err)
	}
	if s := a.State(); s.Protected || len(s.Keys) != 0 {
		t.Fatalf("code removed: %+v", s)
	}
}

// A file whose keys are not valid closes the administration.
func TestBadKeysRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCode(keyCode); err != nil {
		t.Fatal(err)
	}
	for i := range MaxKeys {
		if err := a.AddKey("", newKey(string(rune('a'+i)))); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.AddKey("", newKey("z")); err != ErrTooManyKeys {
		t.Fatalf("too many: %v", err)
	}
	a.f.Keys = append(a.f.Keys, a.f.Keys[0])
	if err := a.save(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("same key twice read")
	}
}
