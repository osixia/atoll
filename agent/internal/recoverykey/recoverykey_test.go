package recoverykey

import (
	"bytes"
	"errors"
	"github.com/osixia/atoll/agent/internal/tpmseal"
	"testing"
)

// fakeTPM seals as a TPM would: the data comes back with its authorization
// alone.
type fakeTPM struct{ objects map[string][]byte }

func (t *fakeTPM) Seal(data, auth []byte) ([]byte, []byte, error) {
	id := []byte{byte(len(t.objects))}
	t.objects[string(id)+string(auth)] = append([]byte{}, data...)
	return id, auth, nil
}

func (t *fakeTPM) Unseal(public, private, auth []byte) ([]byte, error) {
	if !bytes.Equal(private, auth) {
		return nil, tpmseal.ErrAuth
	}
	return bytes.Clone(t.objects[string(public)+string(auth)]), nil
}

// The recovery key of a vault, sealed for the public key, comes back only
// with the code; a new code draws a new pair, the key of before kept under
// the new code alone while keep tells so, the code of before opening
// neither. With and without TPM.
func TestRecoveryKey(t *testing.T) {
	for _, s := range []Sealer{nil, &fakeTPM{objects: map[string][]byte{}}} {
		f, err := Create("le code de l’atelier", s)
		if err != nil {
			t.Fatal(err)
		}
		if !f.Valid() || (s == nil) != (f.Kind == KindCode) {
			t.Fatalf("file %+v", f)
		}
		token, err := Seal(f.Public, []byte("RECOVERY KEY"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Private("un autre code", s); !errors.Is(err, ErrWrongCode) {
			t.Fatalf("wrong code: %v", err)
		}
		private, err := f.Private("le code de l’atelier", s)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Open(private, token); err != nil || string(got) != "RECOVERY KEY" {
			t.Fatalf("opened %q %v", got, err)
		}
		next, keys, err := f.Renew("le code de l’atelier", "un code nouveau", s, func(string) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		if len(keys) != 1 || !next.Valid() || bytes.Equal(next.Public, f.Public) || len(next.Former) != 1 || (s == nil) != (next.Kind == KindCode) {
			t.Fatalf("renewed %+v", next)
		}
		if _, _, err := next.Renew("faux", "x", s, nil); !errors.Is(err, ErrWrongCode) {
			t.Fatalf("renewed by a wrong code: %v", err)
		}
		if _, err := next.Keys("le code de l’atelier", s); !errors.Is(err, ErrWrongCode) {
			t.Fatal("the former code still opens")
		}
		all, err := next.Keys("un code nouveau", s)
		if err != nil || len(all) != 2 {
			t.Fatal(err)
		}
		if got, err := all.Open(token); err != nil || string(got) != "RECOVERY KEY" {
			t.Fatal("the token of before no longer opens")
		}
		private = all[1]
		// Nothing sealed for it any more: forgotten, without the code.
		gone, dropped := next.Forget(func(string) bool { return false })
		if !dropped || len(gone.Former) != 0 || !gone.Valid() {
			t.Fatal("not forgotten")
		}
		if left, _ := gone.Keys("un code nouveau", s); len(left) != 1 {
			t.Fatal("still kept")
		}
		// Not kept at all: the new file opens only its own pair.
		alone, _, err := gone.Renew("un code nouveau", "un troisième code", s, func(string) bool { return false })
		if err != nil || len(alone.Former) != 0 {
			t.Fatalf("kept: %v", err)
		}
		// One bit changed: a byte replaced by "x" was the same once in 256.
		changed := bytes.Clone(token)
		changed[0] ^= 1
		if _, err := Open(private, changed); err == nil {
			t.Fatal("a changed token opened")
		}
	}
}

// The authorization of the lockout opens only with the private key, and
// a token of a vault never stands for it, nor it for a token.
func TestLockoutSealed(t *testing.T) {
	f, err := Create("une phrase assez longue", nil)
	if err != nil {
		t.Fatal(err)
	}
	private, err := f.Private("une phrase assez longue", nil)
	if err != nil {
		t.Fatal(err)
	}
	auth := bytes.Repeat([]byte{5}, LockoutSize)
	sealed, err := SealLockout(f.Public, auth)
	if err != nil || len(sealed) != LockoutSealedSize {
		t.Fatalf("sealed: %d, %v", len(sealed), err)
	}
	if got, err := OpenLockout(private, sealed); err != nil || !bytes.Equal(got, auth) {
		t.Fatalf("opened: %v", err)
	}
	if _, err := Open(private, sealed); err == nil {
		t.Fatal("opened as a token of a vault")
	}
	token, err := Seal(f.Public, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLockout(private, token); err == nil {
		t.Fatal("a token of a vault opened as the lockout")
	}
	other, _ := Create("une autre phrase longue", nil)
	otherPrivate, _ := other.Private("une autre phrase longue", nil)
	if _, err := OpenLockout(otherPrivate, sealed); err == nil {
		t.Fatal("opened by another key")
	}
}
