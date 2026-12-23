// Package guestpackage verifies a single signed guest executable. Neither a
// package nor its metadata can name a path, a script, or an install command.
package guestpackage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/contracts/frame"
	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
	"github.com/osixia/atoll/contracts/guestpackage/capability"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

const (
	Protocol  = capability.Protocol
	MaxBinary = 32 << 20
	MaxHeader = 4096
	Chunk     = 64 << 10
	MaxFrame  = Chunk + 512
	Product   = "osixia-atoll-guest-agent"
)

var ErrInvalid = errors.New("invalid guest update")
var domain = []byte("Osixia Atoll guest-agent update v1\x00")

func CheckCapability(c *updatev1.Capability) error {
	if capability.CheckCapability(c) != nil {
		return ErrInvalid
	}
	return nil
}

func Verify(h *updatev1.Header, key ed25519.PublicKey) (*updatev1.Manifest, error) {
	if h == nil || len(h.Manifest) == 0 || len(h.Manifest) > MaxHeader-128 || len(h.Signature) != ed25519.SignatureSize || len(key) != ed25519.PublicKeySize {
		return nil, ErrInvalid
	}
	signed := append(bytes.Clone(domain), h.Manifest...)
	if !ed25519.Verify(key, signed, h.Signature) {
		return nil, ErrInvalid
	}
	var m updatev1.Manifest
	if strict.Unmarshal(h.Manifest, &m) != nil || m.Product != Product || m.Size == 0 || m.Size > MaxBinary || len(m.Version) == 0 || len(m.Version) > 96 || !utf8.ValidString(m.Version) {
		return nil, ErrInvalid
	}
	for _, r := range m.Version {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return nil, ErrInvalid
		}
	}
	// A package names the only mechanism that may install it.
	if m.UpdaterProtocol != Protocol {
		return nil, ErrInvalid
	}
	if CheckCapability(&updatev1.Capability{System: m.System, Architecture: m.Architecture, UpdaterProtocol: m.UpdaterProtocol, Sequence: m.Sequence, Sha256: m.Sha256}) != nil {
		return nil, ErrInvalid
	}
	return &m, nil
}

func Sign(m *updatev1.Manifest, key ed25519.PrivateKey) (*updatev1.Header, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return nil, err
	}
	h := &updatev1.Header{Manifest: b, Signature: ed25519.Sign(key, append(bytes.Clone(domain), b...))}
	_, err = Verify(h, key.Public().(ed25519.PublicKey))
	return h, err
}

func ReadHeader(r io.Reader, key ed25519.PublicKey) (*updatev1.Header, *updatev1.Manifest, error) {
	var h updatev1.Header
	if err := frame.Read(r, &h, MaxHeader, nil); err != nil {
		return nil, nil, ErrInvalid
	}
	m, err := Verify(&h, key)
	return &h, m, err
}

// CopyBody accepts exactly the signed size and digest, then requires EOF.
// A staging file is never executable or activated before this succeeds.
func CopyBody(dst io.Writer, src io.Reader, m *updatev1.Manifest) error {
	if m == nil || m.Size == 0 || m.Size > MaxBinary {
		return ErrInvalid
	}
	hash := sha256.New()
	n, err := io.CopyN(io.MultiWriter(dst, hash), src, int64(m.Size))
	if err != nil || uint64(n) != m.Size || !bytes.Equal(hash.Sum(nil), m.Sha256) {
		return ErrInvalid
	}
	var extra [1]byte
	if n, err := src.Read(extra[:]); n != 0 || err != io.EOF {
		return ErrInvalid
	}
	return nil
}
