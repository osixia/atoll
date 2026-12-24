// Package signingkey reads the private keys of Osixia that sign files
// published with a release: made beforehand by osixia-atoll-islet keygen,
// never here.
package signingkey

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
)

// Read reads the seed that osixia-atoll-islet keygen writes, in hex, from
// a regular file kept to its owner.
func Read(path string) (ed25519.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&077 != 0 {
		return nil, errors.New("private signing key must be a regular file kept to its owner (chmod 600)")
	}
	data, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("unreadable signing key: make it with osixia-atoll-islet keygen")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}
