// Package mdmexchange closes the regular exchange of a computer with its
// MDM (ARCHITECTURE.md 6.1.1, 7.3), so that osixia-atoll-fetch, which
// carries it and may be compromised, can only lose it or delay it.
//
// Two protections, one over the other. The connection, TLS 1.3 on both
// sides: osixia-atoll-fetch draws a key, for which osixia-atoll-agent makes
// a certificate (Certificate) the MDM checks (CheckCertificate). The
// message: closed for the exchange key of the MDM, then signed by the
// computer (Seal, Open); its answer opens with a key drawn from that message
// alone.
//
// The MDM imports this package too. Everything read here is untrusted:
// bounded, decoded strictly, its signature checked first.
package mdmexchange

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/hpke"
	"encoding/binary"
	"errors"

	"github.com/osixia/atoll/contracts/devicesign"
	mdmexchangev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmexchange/v1"
	"github.com/osixia/atoll/contracts/mdmexchange/wire"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

const (
	// Path is where the exchange is posted, under the origin of the MDM.
	Path = wire.Path
	// Version of the protocol.
	Version = 1
	// Max bounds the message and its answer, closed.
	Max = wire.Max
	// ChallengeSize is that of Answer.challenge.
	ChallengeSize = 32

	domain      = "osixia-atoll exchange v1\x00"
	answerLabel = "osixia-atoll exchange answer v1"
	maxComputer = 128
)

var (
	// ErrInvalid refuses a message or an answer not made for this exchange.
	ErrInvalid = errors.New("échange avec le MDM invalide")
	// ErrVersion refuses a message of another version of the protocol, by a
	// computer that proved who it is.
	ErrVersion = errors.New("version de l’échange avec le MDM inconnue")

	encoding = proto.MarshalOptions{Deterministic: true}
	kdf      = hpke.HKDFSHA256()
	aead     = hpke.AES256GCM()
)

// Link is what an exchange is bound to: the address of the MDM, as the
// organization file gives it, and the technical name of the computer.
type Link struct{ Origin, Computer string }

func (l Link) valid() bool {
	return l.Origin != "" && l.Computer != "" && len(l.Computer) <= maxComputer
}

func (l Link) info() []byte { return fields([]byte(domain), []byte(l.Origin), []byte(l.Computer)) }

// signed is what the computer signs: each field with its length, so that
// none runs into the next.
func signed(l Link, m *mdmexchangev1.SealedExchange) []byte {
	return fields(l.info(), m.Encapsulated, m.Sealed)
}

func fields(out []byte, parts ...[]byte) []byte {
	for _, p := range parts {
		out = binary.BigEndian.AppendUint64(out, uint64(len(p)))
		out = append(out, p...)
	}
	return out
}

// Pending is an exchange sent, waiting for its answer.
type Pending struct{ key []byte }

// Seal is osixia-atoll-agent closing e for the MDM whose exchange key is
// key (Mdm.exchange_key), signed by device, the key of the computer.
func Seal(l Link, key []byte, device crypto.Signer, e *mdmexchangev1.Exchange) ([]byte, *Pending, error) {
	public, err := orgfile.KEM.NewPublicKey(key)
	if err != nil || !l.valid() {
		return nil, nil, ErrInvalid
	}
	plain, err := encoding.Marshal(e)
	if err != nil {
		return nil, nil, err
	}
	encapsulated, sender, err := hpke.NewSender(public, kdf, aead, l.info())
	if err != nil {
		return nil, nil, err
	}
	sealed, err := sender.Seal(nil, plain)
	if err != nil {
		return nil, nil, err
	}
	answer, err := sender.Export(answerLabel, 32)
	if err != nil {
		return nil, nil, err
	}
	m := &mdmexchangev1.SealedExchange{Computer: l.Computer, Encapsulated: encapsulated, Sealed: sealed}
	if m.Signature, err = devicesign.Sign(device, signed(l, m)); err != nil {
		return nil, nil, err
	}
	raw, err := encoding.Marshal(m)
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > Max {
		return nil, nil, ErrInvalid
	}
	return raw, &Pending{key: answer}, nil
}

// Open reads the answer to this exchange, and no other: made by who opened
// it, the MDM.
func (p *Pending) Open(raw []byte) (*mdmexchangev1.Answer, error) {
	a, err := gcm(p.key)
	if err != nil {
		return nil, err
	}
	if len(raw) > Max {
		return nil, ErrInvalid
	}
	plain, err := a.Open(nil, nil, raw, nil)
	if err != nil {
		return nil, ErrInvalid
	}
	answer := new(mdmexchangev1.Answer)
	if !canonical(plain, answer) || answer.Outcome == mdmexchangev1.Outcome_OUTCOME_UNSPECIFIED ||
		(answer.Outcome == mdmexchangev1.Outcome_OUTCOME_CHALLENGE) != (len(answer.Challenge) == ChallengeSize) ||
		len(answer.Challenge) != 0 && len(answer.Challenge) != ChallengeSize {
		return nil, ErrInvalid
	}
	return answer, nil
}

// Received is an exchange the MDM opened, to be answered once.
type Received struct {
	// Exchange is nil with ErrVersion.
	Exchange *mdmexchangev1.Exchange
	key      []byte
}

// Open is the MDM reading raw, from the computer of l, whose key it learned
// at its enrollment: its signature first, then by the private exchange key.
// With ErrVersion, the exchange received can still be answered.
func Open(l Link, private hpke.PrivateKey, device *ecdsa.PublicKey, raw []byte) (*Received, error) {
	m := new(mdmexchangev1.SealedExchange)
	if len(raw) > Max || !l.valid() || !canonical(raw, m) || m.Computer != l.Computer ||
		!devicesign.Verify(device, signed(l, m), m.Signature) {
		return nil, ErrInvalid
	}
	recipient, err := hpke.NewRecipient(m.Encapsulated, private, kdf, aead, l.info())
	if err != nil {
		return nil, ErrInvalid
	}
	plain, err := recipient.Open(nil, m.Sealed)
	if err != nil {
		return nil, ErrInvalid
	}
	key, err := recipient.Export(answerLabel, 32)
	if err != nil {
		return nil, err
	}
	r, e := &Received{key: key}, new(mdmexchangev1.Exchange)
	// Another version is told from a message that is not one.
	if err := proto.Unmarshal(plain, e); err != nil {
		return nil, ErrInvalid
	}
	if e.Version != Version {
		return r, ErrVersion
	}
	if err := strict.Check(e.ProtoReflect()); err != nil {
		return nil, ErrInvalid
	}
	r.Exchange = e
	return r, nil
}

// Seal closes answer for the computer that sent the exchange.
func (r *Received) Seal(answer *mdmexchangev1.Answer) ([]byte, error) {
	plain, err := encoding.Marshal(answer)
	if err != nil {
		return nil, err
	}
	a, err := gcm(r.key)
	if err != nil {
		return nil, err
	}
	raw := a.Seal(nil, nil, plain, nil)
	if len(raw) > Max {
		return nil, ErrInvalid
	}
	return raw, nil
}

// gcm draws its nonces itself, before what it seals.
func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func canonical(raw []byte, m proto.Message) bool {
	if err := strict.Unmarshal(raw, m); err != nil {
		return false
	}
	again, err := encoding.Marshal(m)
	return err == nil && bytes.Equal(again, raw)
}
