package isletfile

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"github.com/osixia/atoll/contracts/distribution"
)

// revoked are the public keys this build of Atoll never trusts, in
// hexadecimal (distribution.RevokedKeys, ARCHITECTURE.md 12.9).
var revoked = distribution.RevokedKeys

// ErrRevoked refuses a new addition, even when unsigned files are allowed.
var ErrRevoked = errors.New("Cet îlot ne peut plus être ajouté. Demandez une nouvelle version à son éditeur.")

// MaxRevoked bounds a list of revoked keys a policy gives.
const MaxRevoked = 256

// ValidRevoked checks a list of revoked keys a policy gives: public Ed25519
// keys, 64 hexadecimal characters each, bounded.
func ValidRevoked(keys []string) bool {
	if len(keys) > MaxRevoked {
		return false
	}
	for _, k := range keys {
		if b, err := hex.DecodeString(k); err != nil || len(b) != ed25519.PublicKeySize {
			return false
		}
	}
	return true
}

// Revoked tells whether a public key is revoked, by Osixia or in extra, the
// list of a policy.
func Revoked(public ed25519.PublicKey, extra []string) bool {
	h := hex.EncodeToString(public)
	match := func(k string) bool { return strings.EqualFold(k, h) }
	return slices.ContainsFunc(revoked, match) || slices.ContainsFunc(extra, match)
}

// Trusted excludes revoked keys. Admission additionally rejects a revoked
// signer with RevokedID, even when no trusted signature is required.
func Trusted(keys []Key, extra []string) []Key {
	return slices.DeleteFunc(slices.Clone(keys), func(k Key) bool { return Revoked(k.Public, extra) })
}

// SignerID is the identifier of the key in a signature (manifest.sig), in
// hexadecimal, empty for a signature too short: what an islet keeps of the
// key that signed its file, to lose « Vérifié » if that key is revoked.
func SignerID(signature []byte) string {
	if len(signature) < keyIDSize {
		return ""
	}
	return hex.EncodeToString(signature[:keyIDSize])
}

// RevokedID tells whether the key of identifier id, as SignerID gives it, is
// revoked by Osixia or in extra.
func RevokedID(id string, extra []string) bool {
	for _, k := range append(slices.Clone(revoked), extra...) {
		b, err := hex.DecodeString(k)
		if err != nil || len(b) != ed25519.PublicKeySize {
			continue
		}
		want := KeyID(b)
		if strings.EqualFold(id, hex.EncodeToString(want[:])) {
			return true
		}
	}
	return false
}
