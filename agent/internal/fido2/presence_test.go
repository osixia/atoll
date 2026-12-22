package fido2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
)

// key is a fake security key of the administrator: it makes a credential
// and signs as a real one, through the outputs of the tools.
type key struct {
	t       *testing.T
	private *ecdsa.PrivateKey
	id      []byte
	// touched: the flag of user presence; cbor: authenticator data as a
	// CBOR byte string, as the tools print it; pin, its code, checked when
	// given (the flag of user verification), unless noUV: a key that
	// signs without saying it checked it.
	touched, cbor, noUV bool
	pin                 string
	calls               []call
	// replay, when set, is answered in place of a new assertion.
	replay []byte
	last   []byte
}

const testPIN = "1234"

func newKey(t *testing.T) *key {
	p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &key{t: t, private: p, id: []byte("admin credential"), touched: true, cbor: true, pin: testPIN}
}

func cborByteString(b []byte) []byte {
	switch {
	case len(b) < 24:
		return append([]byte{0x40 | byte(len(b))}, b...)
	case len(b) < 256:
		return append([]byte{0x58, byte(len(b))}, b...)
	}
	return append([]byte{0x59, byte(len(b) >> 8), byte(len(b))}, b...)
}

func (k *key) authData(attested, verified bool) []byte {
	h := sha256.Sum256([]byte(AdminRelyingParty))
	data := append([]byte{}, h[:]...)
	var flags byte
	if k.touched {
		flags |= flagUserPresent
	}
	if verified && !k.noUV {
		flags |= flagUserVerified
	}
	if attested {
		flags |= flagAttested
	}
	data = append(data, flags, 0, 0, 0, 7)
	if attested {
		data = append(data, make([]byte, 16)...)
		data = binary.BigEndian.AppendUint16(data, uint16(len(k.id)))
		data = append(data, k.id...)
		raw, _ := k.private.PublicKey.Bytes()
		data = append(data, 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21)
		data = append(data, cborByteString(raw[1:33])...)
		data = append(data, 0x22)
		data = append(data, cborByteString(raw[33:])...)
	}
	if k.cbor {
		return cborByteString(data)
	}
	return data
}

func (k *key) run(_ context.Context, name string, args []string, stdin, input []byte) ([]byte, []byte, error) {
	k.calls = append(k.calls, call{name, args, string(stdin), string(input)})
	lines := strings.Split(string(input), "\n")
	b64 := base64.StdEncoding.EncodeToString
	verified := string(stdin) == k.pin+"\n"
	if stdin != nil && !verified {
		return nil, []byte(name + ": FIDO_ERR_PIN_INVALID"), errors.New("exit status 1")
	}
	switch name {
	case "fido2-cred":
		return []byte(strings.Join([]string{lines[0], lines[1], "packed", b64(k.authData(true, verified)), b64(k.id), "c2ln"}, "\n") + "\n"), nil, nil
	case "fido2-assert":
		if lines[2] != b64(k.id) {
			return nil, []byte("fido2-assert: fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS"), errors.New("exit status 1")
		}
		if k.replay != nil {
			return k.replay, nil, nil
		}
		data := k.authData(false, verified)
		raw := data
		if k.cbor {
			raw, _, _ = cborBytes(data)
		}
		cdh, _ := base64.StdEncoding.DecodeString(lines[0])
		digest := sha256.Sum256(append(append([]byte{}, raw...), cdh...))
		sig, err := ecdsa.SignASN1(rand.Reader, k.private, digest[:])
		if err != nil {
			k.t.Fatal(err)
		}
		k.last = []byte(strings.Join([]string{lines[0], lines[1], b64(data), b64(sig)}, "\n") + "\n")
		return k.last, nil, nil
	}
	k.t.Fatalf("command %s", name)
	return nil, nil, nil
}

func TestRegisterThenProve(t *testing.T) {
	for _, cbor := range []bool{true, false} {
		k := newKey(t)
		k.cbor = cbor
		tool := Tool{Run: k.run}
		credential, public, err := tool.Register(context.Background(), "/dev/hidraw3", testPIN)
		if err != nil || !bytes.Equal(credential, k.id) || !ValidPublic(public) {
			t.Fatalf("Register = %q, %v", credential, err)
		}
		// The code by the pipe, never the arguments nor the input.
		c := k.calls[0]
		if !slices.Equal(c.args, []string{"-M", "-i", "/dev/fd/3", "/dev/hidraw3", "es256"}) || c.stdin != testPIN+"\n" || strings.Contains(c.input, testPIN) || strings.Split(c.input, "\n")[1] != AdminRelyingParty {
			t.Fatalf("call %+v", c)
		}
		if err := tool.Prove(context.Background(), "/dev/hidraw3", testPIN, credential, public); err != nil {
			t.Fatalf("Prove: %v", err)
		}
		// With the code of the key and user verification.
		c = k.calls[1]
		if !slices.Equal(c.args, []string{"-G", "-p", "-v", "-i", "/dev/fd/3", "/dev/hidraw3"}) || c.stdin != testPIN+"\n" || strings.Contains(c.input, testPIN) {
			t.Fatalf("call %+v", c)
		}
	}
}

// Without its code, a key registers nor proves nothing; a wrong one is
// the key's to count.
func TestPINRequired(t *testing.T) {
	k := newKey(t)
	tool := Tool{Run: k.run}
	if _, _, err := tool.Register(context.Background(), "/dev/hidraw3", ""); !errors.Is(err, ErrPINForm) || len(k.calls) != 0 {
		t.Fatalf("Register without code: %v %+v", err, k.calls)
	}
	credential, public, err := tool.Register(context.Background(), "/dev/hidraw3", testPIN)
	if err != nil {
		t.Fatal(err)
	}
	if err := tool.Prove(context.Background(), "/dev/hidraw3", "", credential, public); !errors.Is(err, ErrPINForm) || len(k.calls) != 1 {
		t.Fatalf("Prove without code: %v", err)
	}
	if err := tool.Prove(context.Background(), "/dev/hidraw3", "9999", credential, public); !errors.Is(err, ErrWrongPIN) {
		t.Fatalf("Prove, wrong code: %v", err)
	}
}

// A signature without the flag of user verification is refused, at the
// registration as at the proof: the agent checks it, not the key alone.
func TestUserVerificationRequired(t *testing.T) {
	k := newKey(t)
	tool := Tool{Run: k.run}
	credential, public, err := tool.Register(context.Background(), "/dev/hidraw3", testPIN)
	if err != nil {
		t.Fatal(err)
	}
	k.noUV = true
	if err := tool.Prove(context.Background(), "/dev/hidraw3", testPIN, credential, public); err == nil {
		t.Fatal("proved without user verification")
	}
	if _, _, err := tool.Register(context.Background(), "/dev/hidraw3", testPIN); err == nil {
		t.Fatal("registered without user verification")
	}
}

// An assertion seen once does not serve again: its challenge is new each
// time.
func TestReplayRefused(t *testing.T) {
	k := newKey(t)
	tool := Tool{Run: k.run}
	credential, public, err := tool.Register(context.Background(), "/dev/hidraw3", testPIN)
	if err != nil {
		t.Fatal(err)
	}
	if err := tool.Prove(context.Background(), "/dev/hidraw3", testPIN, credential, public); err != nil {
		t.Fatal(err)
	}
	k.replay = k.last
	if err := tool.Prove(context.Background(), "/dev/hidraw3", testPIN, credential, public); err == nil {
		t.Fatal("replayed assertion accepted")
	}
}

func TestProveRefused(t *testing.T) {
	k := newKey(t)
	tool := Tool{Run: k.run}
	credential, public, err := tool.Register(context.Background(), "/dev/hidraw3", testPIN)
	if err != nil {
		t.Fatal(err)
	}
	// Another key with the same credential: its signature is not that of
	// the public key kept.
	other := newKey(t)
	if err := (Tool{Run: other.run}).Prove(context.Background(), "/dev/hidraw3", testPIN, credential, public); err == nil {
		t.Fatal("another key proved")
	}
	// A key without the credential.
	if err := tool.Prove(context.Background(), "/dev/hidraw3", testPIN, []byte("other"), public); !errors.Is(err, ErrOtherKey) {
		t.Fatalf("other credential: %v", err)
	}
	// Not touched.
	k.touched = false
	if err := tool.Prove(context.Background(), "/dev/hidraw3", testPIN, credential, public); err == nil {
		t.Fatal("not touched, proved")
	}
	// A public key not kept by Register.
	if err := tool.Prove(context.Background(), "/dev/hidraw3", testPIN, credential, []byte("junk")); err == nil {
		t.Fatal("junk public key")
	}
}

func TestRegisterRefused(t *testing.T) {
	k := newKey(t)
	k.touched = false
	if _, _, err := (Tool{Run: k.run}).Register(context.Background(), "/dev/hidraw3", testPIN); err == nil {
		t.Fatal("not touched, registered")
	}
	var calls []call
	if _, _, err := (Tool{Run: fake(&calls, "", "fido2-cred: fido_dev_make_cred: FIDO_ERR_PIN_NOT_SET")}).Register(context.Background(), "/dev/hidraw3", testPIN); !errors.Is(err, ErrNoPIN) {
		t.Fatalf("PIN required: %v", err)
	}
	if _, _, err := (Tool{Run: fake(&calls, "", "")}).Register(context.Background(), "/dev/hidraw3", "a\nb"); !errors.Is(err, ErrPINForm) {
		t.Fatalf("PIN on two lines: %v", err)
	}
}
