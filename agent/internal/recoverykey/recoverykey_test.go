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

func (t *fakeTPM) ChangeAuth(public, private, old, auth []byte) ([]byte, error) {
	data, err := t.Unseal(public, private, old)
	if err != nil {
		return nil, err
	}
	t.objects[string(public)+string(auth)] = data
	return auth, nil
}

// The recovery key of a vault, sealed for the public key, comes back only
// with the code; a new code keeps the same key, the former one no longer
// opening it. With and without TPM.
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
		next, err := f.Rewrap("le code de l’atelier", "un code nouveau", s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := next.Rewrap("faux", "x", s); !errors.Is(err, ErrWrongCode) {
			t.Fatalf("rewrapped by a wrong code: %v", err)
		}
		if _, err := next.Private("le code de l’atelier", s); !errors.Is(err, ErrWrongCode) {
			t.Fatal("the former code still opens")
		}
		private, err = next.Private("un code nouveau", s)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Open(private, token); err != nil || string(got) != "RECOVERY KEY" {
			t.Fatal("the token of before no longer opens")
		}
		// One bit changed: a byte replaced by "x" was the same once in 256.
		changed := bytes.Clone(token)
		changed[0] ^= 1
		if _, err := Open(private, changed); err == nil {
			t.Fatal("a changed token opened")
		}
	}
}
