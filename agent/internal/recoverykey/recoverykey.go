// Package recoverykey is the key of the administrator that opens the
// recovery lock of the vaults (ARCHITECTURE.md 6.0.1, « La serrure de
// récupération »): a pair of keys made when the administrator code is set;
// each vault keeps its recovery key encrypted for the public key (HPKE), in
// a token of its header. The private key never stays in clear: sealed by
// a random key protected by the TPM authorization, or by Argon2id without
// TPM; the same protection verifies the administrator code (section 12.10).
package recoverykey

import (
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
	ChangeAuth(public, private, old, auth []byte) ([]byte, error)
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
}

// Valid tells a file whose fields fit its kind.
func (f File) Valid() bool {
	if f.Version != version || len(f.Public) == 0 || len(f.Public) > 4096 || len(f.PrivateKey) != 12+32+16 {
		return false
	}
	if _, err := kem.NewPublicKey(f.Public); err != nil {
		return false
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
	private, err := kem.GenerateKey()
	if err != nil {
		return File{}, err
	}
	public := private.PublicKey().Bytes()
	secret, err := private.Bytes()
	if err != nil {
		return File{}, err
	}
	defer clear(secret)
	key := make([]byte, keyLen)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return File{}, err
	}
	encrypted, err := encrypt(key, secret, public)
	if err != nil {
		return File{}, err
	}
	f := File{Version: version, Public: public, PrivateKey: encrypted}
	if err := f.wrap(key, code, s); err != nil {
		return File{}, err
	}
	return f, nil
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

// Private opens the private key with code.
func (f File) Private(code string, s Sealer) (hpke.PrivateKey, error) {
	secret, err := f.secret(code, s)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	gcm, err := keyGCM(secret)
	if err != nil {
		return nil, err
	}
	private, err := gcm.Open(nil, f.PrivateKey[:gcm.NonceSize()], f.PrivateKey[gcm.NonceSize():], f.Public)
	if err != nil {
		return nil, errors.New("invalid encrypted recovery key")
	}
	defer clear(private)
	return kem.NewPrivateKey(private)
}

// Rewrap keeps the same private key under the code next, opened by code:
// the vaults keep their locks.
func (f File) Rewrap(code, next string, s Sealer) (File, error) {
	if !f.Valid() {
		return File{}, errors.New("invalid administrator protection")
	}
	if f.Kind == KindTPM {
		if s == nil {
			return File{}, errors.New("the TPM that sealed the key is not here")
		}
		private, err := s.ChangeAuth(f.TPMPublic, f.TPMPrivate, tpmAuth(code), tpmAuth(next))
		if err != nil {
			return File{}, sealError(err)
		}
		f.TPMPrivate = private
		return f, nil
	}
	secret, err := f.secret(code, s)
	if err != nil {
		return File{}, err
	}
	defer clear(secret)
	// Keep the persisted mode: a later TPM does not silently change it.
	if err := f.wrap(secret, next, nil); err != nil {
		return File{}, err
	}
	return f, nil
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
