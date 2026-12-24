// Package devicesign is the signature of a computer by its identity key,
// ECDSA P-256, which its TPM may hold (ARCHITECTURE.md 6.1). Its caller
// gives the message its own domain.
package devicesign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"math/big"
)

// Size is r and s, 32 bytes each: as long as an Ed25519 signature, so one
// envelope bounds both.
const Size = 64

// ErrKey refuses a key that is not one of a computer, or that failed.
var ErrKey = errors.New("clé de l’ordinateur inutilisable")

var halfOrder = new(big.Int).Rsh(elliptic.P256().Params().N, 1)

// Sign signs the SHA-256 of msg with the key of the computer, and gives r
// and s at a fixed length, s in the lower half of the order: a relay cannot
// make another valid encoding of the same message. The signature is checked
// before use, a TPM being able to fail.
func Sign(signing crypto.Signer, msg []byte) ([]byte, error) {
	public, ok := signing.Public().(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() {
		return nil, ErrKey
	}
	digest := sha256.Sum256(msg)
	der, err := signing.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	var sig struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) != 0 || sig.R == nil || sig.S == nil {
		return nil, ErrKey
	}
	if sig.S.Cmp(halfOrder) > 0 {
		sig.S.Sub(elliptic.P256().Params().N, sig.S)
	}
	if sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.BitLen() > 256 {
		return nil, ErrKey
	}
	out := make([]byte, Size)
	sig.R.FillBytes(out[:32])
	sig.S.FillBytes(out[32:])
	if !Verify(public, msg, out) {
		return nil, ErrKey
	}
	return out, nil
}

// Verify checks a signature of Sign, and refuses any other encoding of it.
func Verify(public *ecdsa.PublicKey, msg, signature []byte) bool {
	if len(signature) != Size {
		return false
	}
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	if s.Cmp(halfOrder) > 0 {
		return false
	}
	digest := sha256.Sum256(msg)
	return ecdsa.Verify(public, digest[:], r, s)
}
