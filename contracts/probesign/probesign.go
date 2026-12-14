// Package probesign is the signed probe of a tunnel (ARCHITECTURE.md 9.1,
// expert level), shared by osixia-atoll-agent, which checks the answers, and
// osixia-atoll-probe, which the organisation runs to sign them.
//
// The computer asks the page of the probe with a challenge of 32 random
// bytes, in the query parameter Parameter, base64url without padding. The
// page answers with Version, a space, and the Ed25519 signature, in base64,
// of Message: the challenge and the host the computer asked, so that an
// answer neither serves again nor serves for another probe of the same key.
// The answer neither depends on HTTPS nor on the tunnel: only the private
// key of the organisation makes it.
package probesign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
)

const (
	// Parameter is the query parameter of the challenge.
	Parameter = "challenge"
	// Version starts the answer and the signed message.
	Version = "osixia-atoll-probe-v1"
	// ChallengeSize is the size of a challenge.
	ChallengeSize = 32
	// MaxAnswer bounds an answer: Version, a space, a signature in base64
	// and a new line take 111 bytes.
	MaxAnswer = 256
)

// Message is what the key signs for the challenge of a probe asked on host.
func Message(host string, challenge []byte) []byte {
	return append([]byte(Version+"\x00"+strings.ToLower(host)+"\x00"), challenge...)
}

// Answer is the body of the page for a signature.
func Answer(signature []byte) []byte {
	return []byte(Version + " " + base64.StdEncoding.EncodeToString(signature) + "\n")
}

// Verify tells whether answer is the signature, by key, of challenge asked
// on host.
func Verify(key ed25519.PublicKey, host string, challenge, answer []byte) bool {
	if len(key) != ed25519.PublicKeySize || len(challenge) != ChallengeSize || len(answer) > MaxAnswer {
		return false
	}
	text, ok := bytes.CutPrefix(bytes.TrimSuffix(answer, []byte("\n")), []byte(Version+" "))
	if !ok {
		return false
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(string(text))
	if err != nil || len(signature) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(key, Message(host, challenge), signature)
}

// Host is the host a probe of address asks, as its request says it, with
// its port if it has one.
func Host(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return "", errors.New("no host")
	}
	return strings.ToLower(u.Host), nil
}

// WithChallenge is address with challenge in its query.
func WithChallenge(address string, challenge []byte) (string, error) {
	u, err := url.Parse(address)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set(Parameter, base64.RawURLEncoding.EncodeToString(challenge))
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// Challenge is the challenge of a request of query, if it has a valid one.
func Challenge(query url.Values) ([]byte, bool) {
	values := query[Parameter]
	if len(values) != 1 {
		return nil, false
	}
	challenge, err := base64.RawURLEncoding.Strict().DecodeString(values[0])
	return challenge, err == nil && len(challenge) == ChallengeSize
}

// ParseKey reads a public key in base64.
func ParseKey(text string) (ed25519.PublicKey, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("not an Ed25519 public key")
	}
	return key, nil
}
