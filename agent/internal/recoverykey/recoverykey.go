// Package recoverykey is the key of the administrator that opens the
// recovery lock of the vaults (ARCHITECTURE.md 6.0.1, « La serrure de
// récupération »): a pair of keys made when the administrator code is set;
// each vault keeps its recovery key encrypted for the public key (HPKE), in
// a token of its header. The private key never stays in clear: sealed by
// a random key protected by the TPM authorization, or by Argon2id without
// TPM; the same protection verifies the administrator code (section 12.10).
// A change of the code draws a new pair (Renew); the former private keys
// stay, under the new code alone, while a vault designates them.
package recoverykey

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/osixia/atoll/agent/internal/tpmseal"
	"golang.org/x/crypto/argon2"
)

// The suite: hybrid ML-KEM-768 and X25519, against a key broken later.
var (
	kem  = hpke.MLKEM768X25519()
	kdf  = hpke.HKDFSHA256()
	aead = hpke.AES256GCM()
	info = []byte("osixia-atoll recovery key v1")
)

const (
	// KindTPM and KindCode tell how the private key is kept.
	KindTPM  = "tpm"
	KindCode = "code"

	version = 2
	saltLen = 16
	keyLen  = 32
	// The cost of Argon2id, those of the administrator code.
	argonTime    = 3
	argonMemory  = 64 << 10
	argonThreads = 1
)

// ErrWrongCode refuses a code that does not open the private key.
var ErrWrongCode = errors.New("wrong code")

// Sealer is the TPM: data sealed under an authorization it checks, its
// tries limited by it.
type Sealer interface {
	Seal(data, auth []byte) (public, private []byte, err error)
	Unseal(public, private, auth []byte) ([]byte, error)
}

// MaxFormer bounds the former keys a file keeps.
const MaxFormer = 16

// ErrTooManyFormer refuses a change of the code that would keep more than
// MaxFormer former keys.
var ErrTooManyFormer = errors.New("too many former recovery keys")

// Former is a private key of before a change of the code, kept while the
// token of a vault, or of data waiting, is for it: encrypted by the random
// key of the file, so opened by the code of now alone.
type Former struct {
	Public     []byte `json:"public"`
	PrivateKey []byte `json:"privateKey"`
}

// File is the key as osixia-atoll-agent keeps it.
type File struct {
	Version int    `json:"version"`
	Public  []byte `json:"public"`
	// PrivateKey is encrypted by a random 32-byte key, itself protected below.
	PrivateKey []byte `json:"privateKey"`
	Kind       string `json:"kind"`
	// KindCode: Argon2id and AES-256-GCM, the nonce first in Sealed.
	Salt    []byte `json:"salt,omitempty"`
	Time    uint32 `json:"time,omitempty"`
	Memory  uint32 `json:"memory,omitempty"`
	Threads uint8  `json:"threads,omitempty"`
	Sealed  []byte `json:"sealed,omitempty"`
	// KindTPM: the object the TPM sealed.
	TPMPublic  []byte `json:"tpmPublic,omitempty"`
	TPMPrivate []byte `json:"tpmPrivate,omitempty"`
	// Former are the keys of before, while something is sealed for them.
	Former []Former `json:"former,omitempty"`
}

// Valid tells a file whose fields fit its kind.
func (f File) Valid() bool {
	if f.Version != version || len(f.Public) == 0 || len(f.Public) > 4096 || len(f.PrivateKey) != 12+32+16 {
		return false
	}
	if _, err := kem.NewPublicKey(f.Public); err != nil {
		return false
	}
	if len(f.Former) > MaxFormer {
		return false
	}
	seen := map[string]bool{string(f.Public): true}
	for _, former := range f.Former {
		if len(former.Public) == 0 || len(former.Public) > 4096 || len(former.PrivateKey) != 12+32+16 || seen[string(former.Public)] {
			return false
		}
		if _, err := kem.NewPublicKey(former.Public); err != nil {
			return false
		}
		seen[string(former.Public)] = true
	}
	switch f.Kind {
	case KindCode:
		return len(f.Salt) == saltLen && f.Time > 0 && f.Time <= argonTime && f.Memory >= 8*uint32(f.Threads) && f.Memory <= argonMemory && f.Threads > 0 && f.Threads <= 4 && len(f.Sealed) == 12+keyLen+16 && len(f.TPMPublic) == 0 && len(f.TPMPrivate) == 0
	case KindTPM:
		return len(f.TPMPublic) > 0 && len(f.TPMPublic) < 4096 && len(f.TPMPrivate) > 0 && len(f.TPMPrivate) < 4096 && len(f.Salt) == 0 && f.Time == 0 && f.Memory == 0 && f.Threads == 0 && len(f.Sealed) == 0
	}
	return false
}

// tpmAuth is the authorization of the sealed object: a digest of the code,
// the size the TPM takes.
func tpmAuth(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

// Create makes a pair of keys and keeps its private key under code: sealed
// by s, the TPM, or encrypted by the code without one (s nil).
func Create(code string, s Sealer) (File, error) {
	f, key, err := create(code, s)
	clear(key)
	return f, err
}

// create is Create, giving also the random key of the file, for the
// caller to clear.
func create(code string, s Sealer) (File, []byte, error) {
	private, err := kem.GenerateKey()
	if err != nil {
		return File{}, nil, err
	}
	public := private.PublicKey().Bytes()
	secret, err := private.Bytes()
	if err != nil {
		return File{}, nil, err
	}
	defer clear(secret)
	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		return File{}, nil, err
	}
	encrypted, err := encrypt(key, secret, public)
	if err != nil {
		clear(key)
		return File{}, nil, err
	}
	f := File{Version: version, Public: public, PrivateKey: encrypted}
	if err := f.wrap(key, code, s); err != nil {
		clear(key)
		return File{}, nil, err
	}
	return f, key, nil
}

func (f *File) wrap(secret []byte, code string, s Sealer) error {
	if s != nil {
		pub, priv, err := s.Seal(secret, tpmAuth(code))
		if err != nil {
			return err
		}
		f.Kind, f.TPMPublic, f.TPMPrivate = KindTPM, pub, priv
		f.Salt, f.Time, f.Memory, f.Threads, f.Sealed = nil, 0, 0, 0, nil
		return nil
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	f.Kind, f.Salt, f.Time, f.Memory, f.Threads = KindCode, salt, argonTime, argonMemory, argonThreads
	f.TPMPublic, f.TPMPrivate = nil, nil
	gcm, err := f.gcm(code)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	f.Sealed = gcm.Seal(nonce, nonce, secret, f.Public)
	return nil
}

func (f File) gcm(code string) (cipher.AEAD, error) {
	key := argon2.IDKey([]byte(code), f.Salt, f.Time, f.Memory, f.Threads, keyLen)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// secret opens the private key with code.
func (f File) secret(code string, s Sealer) ([]byte, error) {
	if !f.Valid() {
		return nil, errors.New("invalid administrator protection")
	}
	switch f.Kind {
	case KindTPM:
		if s == nil {
			return nil, errors.New("the TPM that sealed the key is not here")
		}
		secret, err := s.Unseal(f.TPMPublic, f.TPMPrivate, tpmAuth(code))
		if err != nil {
			return nil, sealError(err)
		}
		if len(secret) != keyLen {
			clear(secret)
			return nil, errors.New("invalid sealed secret")
		}
		return secret, nil
	case KindCode:
		gcm, err := f.gcm(code)
		if err != nil {
			return nil, err
		}
		n := gcm.NonceSize()
		secret, err := gcm.Open(nil, f.Sealed[:n], f.Sealed[n:], f.Public)
		if err != nil {
			return nil, ErrWrongCode
		}
		return secret, nil
	}
	return nil, errors.New("unknown kind of key")
}

// Keys are the private keys a file opens: the one of now first, then the
// former ones.
type Keys []hpke.PrivateKey

// Current is the private key of now, nil without one.
func (k Keys) Current() hpke.PrivateKey {
	if len(k) == 0 {
		return nil
	}
	return k[0]
}

// Open gives back the recovery key a token holds, sealed for one of the
// keys.
func (k Keys) Open(token []byte) ([]byte, error) {
	for _, private := range k {
		if recovery, err := Open(private, token); err == nil {
			return recovery, nil
		}
	}
	return nil, errors.New("no recovery key opens this token")
}

// open decrypts a private key encrypted by key for public.
func open(key, encrypted, public []byte) (hpke.PrivateKey, error) {
	gcm, err := keyGCM(key)
	if err != nil {
		return nil, err
	}
	private, err := gcm.Open(nil, encrypted[:gcm.NonceSize()], encrypted[gcm.NonceSize():], public)
	if err != nil {
		return nil, errors.New("invalid encrypted recovery key")
	}
	defer clear(private)
	return kem.NewPrivateKey(private)
}

// Private opens the private key with code.
func (f File) Private(code string, s Sealer) (hpke.PrivateKey, error) {
	secret, err := f.secret(code, s)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	return open(secret, f.PrivateKey, f.Public)
}

// Keys opens the private key of now and the former ones with code.
func (f File) Keys(code string, s Sealer) (Keys, error) {
	secret, err := f.secret(code, s)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	return f.keys(secret)
}

func (f File) keys(secret []byte) (Keys, error) {
	current, err := open(secret, f.PrivateKey, f.Public)
	if err != nil {
		return nil, err
	}
	keys := Keys{current}
	for _, former := range f.Former {
		private, err := open(secret, former.PrivateKey, former.Public)
		if err != nil {
			return nil, err
		}
		keys = append(keys, private)
	}
	return keys, nil
}

// Renew draws a new pair under the code next, once code opens this one
// (ARCHITECTURE.md 12.10): a new random key, sealed again by the TPM, or
// by Argon2id, as this one is. The private key of now and the former ones
// for which keep tells that something is sealed stay as former keys,
// encrypted by the new random key alone: the code of before, with a copy
// of this file, opens neither the new pair nor what the new file keeps.
// It gives back the keys this file opened, the one of now first.
func (f File) Renew(code, next string, s Sealer, keep func(print string) bool) (File, Keys, error) {
	if !f.Valid() {
		return File{}, nil, errors.New("invalid administrator protection")
	}
	secret, err := f.secret(code, s)
	if err != nil {
		return File{}, nil, err
	}
	defer clear(secret)
	keys, err := f.keys(secret)
	if err != nil {
		return File{}, nil, err
	}
	kept := []Former{{Public: f.Public}}
	kept = append(kept, f.Former...)
	// Keep the persisted mode: a later TPM does not silently change it.
	sealer := s
	if f.Kind == KindCode {
		sealer = nil
	}
	n, key, err := create(next, sealer)
	if err != nil {
		return File{}, nil, err
	}
	defer clear(key)
	for i, former := range kept {
		if keep != nil && !keep(Print(former.Public)) {
			continue
		}
		raw, err := keys[i].Bytes()
		if err != nil {
			return File{}, nil, err
		}
		encrypted, err := encrypt(key, raw, former.Public)
		clear(raw)
		if err != nil {
			return File{}, nil, err
		}
		n.Former = append(n.Former, Former{Public: bytes.Clone(former.Public), PrivateKey: encrypted})
	}
	if len(n.Former) > MaxFormer {
		return File{}, nil, ErrTooManyFormer
	}
	return n, keys, nil
}

// Forget drops the former keys for which keep tells that nothing is
// sealed any more; no code: their encrypted copy is only removed. It
// tells whether one went.
func (f File) Forget(keep func(print string) bool) (File, bool) {
	var former []Former
	for _, k := range f.Former {
		if keep(Print(k.Public)) {
			former = append(former, k)
		}
	}
	if len(former) == len(f.Former) {
		return f, false
	}
	f.Former = former
	return f, true
}

// FormerPrints are the prints of the former keys.
func (f File) FormerPrints() []string {
	prints := make([]string, 0, len(f.Former))
	for _, k := range f.Former {
		prints = append(prints, Print(k.Public))
	}
	return prints
}

// Verify checks the authorization without decrypting the recovery private key.
func (f File) Verify(code string, s Sealer) error {
	secret, err := f.secret(code, s)
	clear(secret)
	return err
}

func sealError(err error) error {
	if errors.Is(err, tpmseal.ErrAuth) {
		return ErrWrongCode
	}
	return err
}

func keyGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encrypt(key, data, aad []byte) ([]byte, error) {
	gcm, err := keyGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, data, aad), nil
}

// Print is the print of a public key, kept beside a token so that the
// vault whose token is for another key gets a new lock.
func Print(public []byte) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:16])
}

// Seal encrypts the recovery key of a vault for the public key, the token
// of its header.
func Seal(public, recovery []byte) ([]byte, error) {
	pk, err := kem.NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, kdf, aead, info, recovery)
}

// Open gives back the recovery key a token holds.
func Open(private hpke.PrivateKey, token []byte) ([]byte, error) {
	return hpke.Open(private, kdf, aead, info, token)
}

// The authorization of the lockout of the TPM (ARCHITECTURE.md 12.10) is
// kept encrypted for the same public key, under an info of its own: a
// token of a vault and it never stand for each other.
var lockoutInfo = []byte("osixia-atoll lockout authorization v1")

// LockoutSize is that of an authorization of the lockout, and
// LockoutSealedSize that of it sealed: the encapsulated key of the KEM,
// the authorization, the tag.
const (
	LockoutSize       = 32
	LockoutSealedSize = 1120 + LockoutSize + 16
)

// SealLockout encrypts auth, an authorization of the lockout, for public.
func SealLockout(public, auth []byte) ([]byte, error) {
	if len(auth) != LockoutSize {
		return nil, errors.New("invalid lockout authorization")
	}
	pk, err := kem.NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, kdf, aead, lockoutInfo, auth)
}

// OpenLockout gives back the authorization of the lockout sealed holds.
func OpenLockout(private hpke.PrivateKey, sealed []byte) ([]byte, error) {
	if len(sealed) != LockoutSealedSize {
		return nil, errors.New("invalid sealed lockout authorization")
	}
	auth, err := hpke.Open(private, kdf, aead, lockoutInfo, sealed)
	if err != nil {
		return nil, errors.New("invalid sealed lockout authorization")
	}
	if len(auth) != LockoutSize {
		clear(auth)
		return nil, errors.New("invalid lockout authorization")
	}
	return auth, nil
}
