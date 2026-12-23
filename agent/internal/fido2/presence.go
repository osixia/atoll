package fido2

// The security key of the administrator (ARCHITECTURE.md 12.10, « Clé de
// sécurité de l’administrateur »): a second factor beside the
// administrator code, proved by a signature of the key over a challenge
// drawn each time, under its own code and a touch, which
// osixia-atoll-agent checks itself against the public key kept at the
// registration, the key saying in what it signed that it checked its code. Nothing it keeps opens
// anything: a copy of it does not stand in for the key, and an assertion
// seen once does not serve again, its challenge being new each time.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
)

// AdminRelyingParty names the credentials made for the administrator,
// apart from those of the vaults.
const AdminRelyingParty = "osixia-atoll-admin"

// MaxCredential bounds the identifier of a credential.
const MaxCredential = 1024

// flags of the authenticator data.
const (
	flagUserPresent  = 0x01
	flagUserVerified = 0x04
	flagAttested     = 0x40
	flagExtensions   = 0x80
)

var errAuthData = errors.New("fido2: authenticator data")

// Register makes on the key at path a credential for the administrator,
// under the code of the key (pin), which it must have (SetPIN), and a
// touch. It returns the identifier of the credential and its public
// key (PKIX, P-256), read from the authenticator data the key signed.
func (t Tool) Register(ctx context.Context, path, pin string) (credential, public []byte, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, nil, err
	}
	cdh := base64.StdEncoding.EncodeToString(raw)
	userID := make([]byte, 32)
	if _, err := rand.Read(userID); err != nil {
		return nil, nil, err
	}
	if err := CheckPIN(pin); err != nil {
		return nil, nil, err
	}
	input := strings.Join([]string{cdh, AdminRelyingParty, "administrateur", base64.StdEncoding.EncodeToString(userID)}, "\n") + "\n"
	out, stderr, err := t.Run(ctx, "fido2-cred", []string{"-M", "-i", "/dev/fd/3", path, "es256"}, []byte(pin+"\n"), []byte(input))
	if err != nil {
		return nil, nil, fail("fido2-cred", stderr, err)
	}
	// client data hash, relying party, format, authenticator data, then
	// the identifier of the credential.
	lines := strings.Split(string(out), "\n")
	if len(lines) < 5 || lines[0] != cdh || lines[1] != AdminRelyingParty {
		return nil, nil, errors.New("fido2-cred: output")
	}
	credential, err = base64.StdEncoding.DecodeString(lines[4])
	if err != nil || len(credential) == 0 || len(credential) > MaxCredential {
		return nil, nil, errors.New("fido2-cred: credential identifier")
	}
	data, err := decodeAuthData(lines[3])
	if err != nil {
		return nil, nil, err
	}
	id, key, err := attested(data, AdminRelyingParty)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(id, credential) {
		return nil, nil, errAuthData
	}
	public, err = x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, nil, err
	}
	return credential, public, nil
}

// Prove asks the key at path to sign a challenge drawn now with
// credential, under its code (pin) and a touch, and checks the signature
// against public: nil only for the key registered, which says it checked
// its code and was touched now. A key that does not have the credential
// answers ErrOtherKey, without a touch; the key counts and limits the
// wrong codes itself (ErrWrongPIN, ErrReplug, ErrBlocked).
func (t Tool) Prove(ctx context.Context, path, pin string, credential, public []byte) error {
	key, err := parsePublic(public)
	if err != nil || len(credential) == 0 || len(credential) > MaxCredential {
		return errors.New("fido2: credential kept")
	}
	if err := CheckPIN(pin); err != nil {
		return err
	}
	cdhRaw := make([]byte, 32)
	if _, err := rand.Read(cdhRaw); err != nil {
		return err
	}
	cdh := base64.StdEncoding.EncodeToString(cdhRaw)
	input := strings.Join([]string{cdh, AdminRelyingParty, base64.StdEncoding.EncodeToString(credential)}, "\n") + "\n"
	out, stderr, err := t.Run(ctx, "fido2-assert", []string{"-G", "-p", "-v", "-i", "/dev/fd/3", path}, []byte(pin+"\n"), []byte(input))
	if err != nil {
		return fail("fido2-assert", stderr, err)
	}
	// client data hash, relying party, authenticator data, signature.
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != 4 || lines[0] != cdh || lines[1] != AdminRelyingParty {
		return errors.New("fido2-assert: output")
	}
	data, err := decodeAuthData(lines[2])
	if err != nil {
		return err
	}
	if len(data) < 37 || !bytes.Equal(data[:32], rpHash(AdminRelyingParty)) || data[32]&flagUserPresent == 0 || data[32]&flagUserVerified == 0 {
		return errAuthData
	}
	sig, err := base64.StdEncoding.DecodeString(lines[3])
	if err != nil || len(sig) == 0 || len(sig) > 128 {
		return errors.New("fido2-assert: signature")
	}
	digest := sha256.Sum256(append(append([]byte{}, data...), cdhRaw...))
	if !ecdsa.VerifyASN1(key, digest[:], sig) {
		return errors.New("fido2-assert: signature not valid")
	}
	return nil
}

// Holds tells whether the key at path has credential, of the
// administrator, without its code nor a touch: false too when the key does
// not say, as one that wants its code first.
func (t Tool) Holds(ctx context.Context, path string, credential []byte) bool {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil || len(credential) == 0 || len(credential) > MaxCredential {
		return false
	}
	input := strings.Join([]string{base64.StdEncoding.EncodeToString(raw), AdminRelyingParty, base64.StdEncoding.EncodeToString(credential)}, "\n") + "\n"
	_, _, err := t.Run(ctx, "fido2-assert", []string{"-G", "-t", "up=false", "-i", "/dev/fd/3", path}, nil, []byte(input))
	return err == nil
}

func rpHash(rp string) []byte {
	h := sha256.Sum256([]byte(rp))
	return h[:]
}

// decodeAuthData reads the authenticator data the tools print: base64 of
// its CBOR byte string, or of the data itself.
func decodeAuthData(line string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(line)
	if err != nil || len(b) < 37 || len(b) > 4096 {
		return nil, errAuthData
	}
	if inner, rest, err := cborBytes(b); err == nil && len(rest) == 0 && len(inner) >= 37 {
		return inner, nil
	}
	return b, nil
}

// attested reads the credential and its public key from authenticator
// data with attested credential data, for rp, touched and under the code
// of the key.
func attested(data []byte, rp string) ([]byte, *ecdsa.PublicKey, error) {
	if len(data) < 37+16+2 || !bytes.Equal(data[:32], rpHash(rp)) || data[32]&(flagUserPresent|flagUserVerified) != flagUserPresent|flagUserVerified || data[32]&flagAttested == 0 {
		return nil, nil, errAuthData
	}
	rest := data[37+16:]
	n := int(binary.BigEndian.Uint16(rest))
	rest = rest[2:]
	if n == 0 || n > MaxCredential || len(rest) < n {
		return nil, nil, errAuthData
	}
	id := rest[:n]
	key, rest, err := coseKey(rest[n:])
	if err != nil {
		return nil, nil, err
	}
	if data[32]&flagExtensions == 0 && len(rest) != 0 {
		return nil, nil, errAuthData
	}
	return id, key, nil
}

// coseKey reads an EC2 P-256 key for ES256 (RFC 9053), the rest after it.
func coseKey(b []byte) (*ecdsa.PublicKey, []byte, error) {
	if len(b) == 0 || b[0]>>5 != 5 || b[0]&0x1f > 8 {
		return nil, nil, errAuthData
	}
	entries := int(b[0] & 0x1f)
	b = b[1:]
	var kty, alg, crv int64
	var x, y []byte
	for range entries {
		label, rest, err := cborInt(b)
		if err != nil {
			return nil, nil, err
		}
		b = rest
		switch label {
		case 1, 3, -1:
			v, rest, err := cborInt(b)
			if err != nil {
				return nil, nil, err
			}
			b = rest
			switch label {
			case 1:
				kty = v
			case 3:
				alg = v
			default:
				crv = v
			}
		case -2, -3:
			v, rest, err := cborBytes(b)
			if err != nil {
				return nil, nil, err
			}
			b = rest
			if label == -2 {
				x = v
			} else {
				y = v
			}
		default:
			return nil, nil, errAuthData
		}
	}
	if kty != 2 || alg != -7 || crv != 1 || len(x) != 32 || len(y) != 32 {
		return nil, nil, errAuthData
	}
	raw := append(append([]byte{4}, x...), y...)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return nil, nil, errAuthData
	}
	return key, b, nil
}

// cborHead reads the head of a CBOR item: major type and argument.
func cborHead(b []byte) (major byte, arg uint64, rest []byte, err error) {
	if len(b) == 0 {
		return 0, 0, nil, errAuthData
	}
	major, info := b[0]>>5, b[0]&0x1f
	b = b[1:]
	switch {
	case info < 24:
		return major, uint64(info), b, nil
	case info == 24 && len(b) >= 1:
		return major, uint64(b[0]), b[1:], nil
	case info == 25 && len(b) >= 2:
		return major, uint64(binary.BigEndian.Uint16(b)), b[2:], nil
	}
	return 0, 0, nil, errAuthData
}

func cborInt(b []byte) (int64, []byte, error) {
	major, arg, rest, err := cborHead(b)
	if err != nil || arg > 1<<16 {
		return 0, nil, errAuthData
	}
	switch major {
	case 0:
		return int64(arg), rest, nil
	case 1:
		return -1 - int64(arg), rest, nil
	}
	return 0, nil, errAuthData
}

func cborBytes(b []byte) ([]byte, []byte, error) {
	major, arg, rest, err := cborHead(b)
	if err != nil || major != 2 || arg > uint64(len(rest)) {
		return nil, nil, errAuthData
	}
	return rest[:arg], rest[arg:], nil
}

func parsePublic(der []byte) (*ecdsa.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("fido2: public key")
	}
	return key, nil
}

// ValidPublic tells whether der is a public key Prove takes.
func ValidPublic(der []byte) bool {
	_, err := parsePublic(der)
	return err == nil
}
