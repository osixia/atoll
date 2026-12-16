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
	priv, err := systemPrivateKey(secret)
	if err != nil {
		return "", err
	}
	return systemPublicKey(priv), nil
}

func systemPublicKey(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
}

func systemPrivateKey(secret string) (ed25519.PrivateKey, error) {
	lines := strings.Fields(secret)
	if len(lines) != 1 {
		return nil, errors.New("expected one ed25519 secret key, in OSTree's base64 format")
	}
	raw, err := base64.StdEncoding.DecodeString(lines[0])
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("not an ed25519 secret key in OSTree's base64 format")
	}
	priv := ed25519.PrivateKey(raw)
	derived := ed25519.NewKeyFromSeed(priv.Seed())
	if !priv.Equal(derived) {
		return nil, errors.New("the public half does not match the secret key")
	}
	return priv, nil
}
