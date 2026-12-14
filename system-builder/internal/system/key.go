package system

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
)

// NewKey makes a system key in OSTree's ed25519 formats: the secret is the
// base64 of the seed followed by the public key, the public key the base64
// of its 32 bytes.
func NewKey() (secret, public string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub), nil
}

// PublicFromSecret checks a secret key and returns its public key.
func PublicFromSecret(secret string) (string, error) {
	lines := strings.Fields(secret)
	if len(lines) != 1 {
		return "", errors.New("expected one ed25519 secret key, in OSTree's base64 format")
	}
	raw, err := base64.StdEncoding.DecodeString(lines[0])
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return "", errors.New("not an ed25519 secret key in OSTree's base64 format")
	}
	priv := ed25519.PrivateKey(raw)
	derived := ed25519.NewKeyFromSeed(priv.Seed())
	if !priv.Equal(derived) {
		return "", errors.New("the public half does not match the secret key")
	}
	return base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)), nil
}
