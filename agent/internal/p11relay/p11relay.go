// Package p11relay lets wpa_supplicant, in the network VM, sign in by
// certificate with a key it never has (ARCHITECTURE.md 9.5): the key stays
// in the TPM of the computer, and osixia-atoll-agent signs. OpenSSL loads the
// key by pkcs11-provider, whose PKCS #11 module is p11-kit-client.so, which
// sends each call to a Unix socket; this package answers there, as a token
// that holds one ECDSA P-256 key per network, and does nothing but sign a
// SHA-256 digest: every other operation is refused. It has no secret, and
// the VM no right by it: osixia-atoll-agent decides of each signature.
package p11relay

import (
	"crypto/ecdsa"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"hash"
	"io"
	"log"
	"math/big"
	"net"
	"slices"
)

// Key is a key the token shows.
type Key struct {
	// Name is that of the connection it serves, in its address (PEM).
	Name   string
	Public *ecdsa.PublicKey
}

// Token is what the relay serves.
type Token struct {
	// Keys are the keys of the token now.
	Keys func() []Key
	// Sign has the digest signed for the connection name, in ASN.1.
	Sign func(name string, digest []byte) ([]byte, error)
}

const (
	tokenLabel   = "osixia-atoll"
	manufacturer = "Osixia"
	// slot is the only slot, never 0, which some callers take for none.
	slot = 1
	// Bounds of a connection of p11-kit-client.so.
	maxSessions = 16
	maxTemplate = 32
	// visibleString is the ASN.1 type encoding/asn1 has no name for.
	visibleString = 26
)

// PEM is the private key of name as OpenSSL takes it: the address of the
// key in the token, nothing secret (pkcs11-provider, « URIs in PEM files »).
// name is made of letters, digits and hyphens.
func PEM(name string) []byte {
	der, err := asn1.Marshal(struct {
		Description asn1.RawValue
		URI         string `asn1:"utf8"`
	}{asn1.RawValue{Tag: visibleString, Bytes: []byte("PKCS#11 Provider URI v1.0")}, "pkcs11:token=" + tokenLabel + ";object=" + name + ";type=private"})
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PKCS#11 PROVIDER URI", Bytes: der})
}

// Serve answers on l until it closes.
func (t Token) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			if err := t.serve(c); err != nil && !errors.Is(err, io.EOF) {
				log.Printf("PKCS #11: %v", err)
			}
		}()
	}
}

func (t Token) serve(c io.ReadWriter) error {
	var version [1]byte
	if _, err := io.ReadFull(c, version[:]); err != nil {
		return err
	}
	// Version 0 of the protocol has all that is served here.
	if _, err := c.Write([]byte{0}); err != nil {
		return err
	}
	s := &server{token: t, sessions: map[uint64]*session{}}
	for {
		code, message, err := readCall(c)
		if err != nil {
			return err
		}
		answer, err := s.handle(message)
		if err != nil {
			return err
		}
		if err := writeCall(c, code, answer); err != nil {
			return err
		}
	}
}

// server is a connection of p11-kit-client.so.
type server struct {
	token    Token
	sessions map[uint64]*session
	next     uint64
}

// session is a session of the token: the objects a search found, and what
// signs.
type session struct {
	found   []uint64
	finding bool
	signing *Key
	// hash hashes the message, nil when a digest is given.
	hash hash.Hash
}

// The calls served, by their number, with their signature and that of their
// answer (p11_rpc_calls).
type call struct {
	request, response string
	run               func(*server, *reader, *writer) uint64
}

var calls = map[uint32]call{
	1:  {"ayyay", "", (*server).initialize},
	2:  {"", "", (*server).nothing},
	3:  {"", "vsusv", (*server).info},
	4:  {"yfu", "au", (*server).slots},
	5:  {"u", "ssuvv", (*server).slotInfo},
	6:  {"u", "ssssuuuuuuuuuuuvvs", (*server).tokenInfo},
	7:  {"ufu", "au", (*server).mechanisms},
	8:  {"uu", "uuu", (*server).mechanismInfo},
	10: {"uu", "u", (*server).openSession},
	11: {"u", "", (*server).closeSession},
	12: {"u", "", (*server).closeSessions},
	13: {"u", "uuuu", (*server).sessionInfo},
	24: {"uufA", "aAu", (*server).attributes},
	26: {"uaA", "", (*server).find},
	27: {"ufu", "au", (*server).findNext},
	28: {"u", "", (*server).findEnd},
	42: {"uMu", "", (*server).signInit},
	43: {"uayfy", "ay", (*server).sign},
	44: {"uay", "", (*server).signUpdate},
	45: {"ufy", "ay", (*server).signFinal},
}

// Results of PKCS #11.
const (
	ok                   = 0x00
	slotIDInvalid        = 0x03
	generalError         = 0x05
	argumentsBad         = 0x07
	attributeTypeInvalid = 0x12
	dataLenRange         = 0x21
	deviceError          = 0x30
	functionNotSupported = 0x54
	keyHandleInvalid     = 0x60
	mechanismInvalid     = 0x70
	objectHandleInvalid  = 0x82
	operationActive      = 0x90
	operationNotStarted  = 0x91
	sessionCount         = 0xb1
	sessionHandleInvalid = 0xb3
)

// handle answers a message; an error closes the connection: the message is
// not one of p11-kit.
func (s *server) handle(message []byte) ([]byte, error) {
	r := &reader{b: message}
	id := r.uint32()
	signature := string(r.raw())
	if r.bad {
		return nil, errWire
	}
	c, served := calls[id]
	if !served {
		return failure(functionNotSupported), nil
	}
	if signature != c.request {
		return nil, errWire
	}
	w := &writer{}
	w.uint32(id)
	w.raw([]byte(c.response))
	result := c.run(s, r, w)
	if !r.done() {
		return nil, errWire
	}
	if result != ok {
		return failure(result), nil
	}
	return w.b, nil
}

// failure is the answer to a call that failed.
func failure(result uint64) []byte {
	w := &writer{}
	w.uint32(0)
	w.raw([]byte("u"))
	w.ulong(result)
	return w.b
}

func (s *server) nothing(*reader, *writer) uint64 { return ok }

func (s *server) initialize(r *reader, _ *writer) uint64 {
	if string(r.array()) != "PRIVATE-GNOME-KEYRING-PKCS11-PROTOCOL-V-1" {
		r.bad = true
	}
	r.byte()
	r.array()
	return ok
}

func (s *server) info(_ *reader, w *writer) uint64 {
	w.version(2, 40)
	w.text(manufacturer, 32)
	w.ulong(0)
	w.text(tokenLabel, 32)
	w.version(1, 0)
	return ok
}

func (s *server) slots(r *reader, w *writer) uint64 {
	r.byte()
	w.ulongs([]uint64{slot}, r.uint32())
	return ok
}

func (s *server) slotInfo(r *reader, w *writer) uint64 {
	if r.ulong() != slot {
		return slotIDInvalid
	}
	w.text(tokenLabel, 64)
	w.text(manufacturer, 32)
	w.ulong(0x1) // a token is present
	w.version(1, 0)
	w.version(1, 0)
	return ok
}

func (s *server) tokenInfo(r *reader, w *writer) uint64 {
	if r.ulong() != slot {
		return slotIDInvalid
	}
	w.text(tokenLabel, 32)
	w.text(manufacturer, 32)
	w.text("relay", 16)
	w.text("1", 16)
	// Write protected, initialized, without a PIN.
	w.ulong(0x2 | 0x400)
	w.ulong(maxSessions)
	w.ulong(uint64(len(s.sessions)))
	w.ulong(0)
	for range 7 {
		w.ulong(0)
	}
	w.version(1, 0)
	w.version(1, 0)
	w.text("", 16)
	return ok
}

const (
	ecdsaRaw    = 0x1041
	ecdsaSHA256 = 0x1044
)

func (s *server) mechanisms(r *reader, w *writer) uint64 {
	id, room := r.ulong(), r.uint32()
	if id != slot {
		return slotIDInvalid
	}
	w.ulongs([]uint64{ecdsaRaw, ecdsaSHA256}, room)
	return ok
}

func (s *server) mechanismInfo(r *reader, w *writer) uint64 {
	id, mechanism := r.ulong(), r.ulong()
	if id != slot {
		return slotIDInvalid
	}
	if mechanism != ecdsaRaw && mechanism != ecdsaSHA256 {
		return mechanismInvalid
	}
	w.ulong(256)
	w.ulong(256)
	// Signs, on a prime curve named, its points uncompressed.
	w.ulong(0x800 | 0x100000 | 0x800000 | 0x1000000)
	return ok
}

func (s *server) openSession(r *reader, w *writer) uint64 {
	id := r.ulong()
	r.ulong()
	if id != slot {
		return slotIDInvalid
	}
	if len(s.sessions) >= maxSessions {
		return sessionCount
	}
	s.next++
	s.sessions[s.next] = &session{}
	w.ulong(s.next)
	return ok
}

func (s *server) closeSession(r *reader, _ *writer) uint64 {
	id := r.ulong()
	if s.sessions[id] == nil {
		return sessionHandleInvalid
	}
	delete(s.sessions, id)
	return ok
}

func (s *server) closeSessions(r *reader, _ *writer) uint64 {
	if r.ulong() != slot {
		return slotIDInvalid
	}
	clear(s.sessions)
	return ok
}

func (s *server) sessionInfo(r *reader, w *writer) uint64 {
	if s.sessions[r.ulong()] == nil {
		return sessionHandleInvalid
	}
	w.ulong(slot)
	w.ulong(0)   // public, read only
	w.ulong(0x4) // serial
	w.ulong(0)
	return ok
}

// errNoKey is a key gone since it was found.
var errNoKey = errors.New("no such key")

// key gives the key of name now.
func (s *server) key(name string) (Key, error) {
	list := s.token.Keys()
	if i := slices.IndexFunc(list, func(k Key) bool { return k.Name == name }); i >= 0 {
		return list[i], nil
	}
	return Key{}, errNoKey
}

// rawSignature gives r and s side by side, as PKCS #11 does.
func rawSignature(der []byte) ([]byte, error) {
	var v struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &v); err != nil || len(rest) != 0 || v.R.Sign() <= 0 || v.S.Sign() <= 0 || v.R.BitLen() > 256 || v.S.BitLen() > 256 {
		return nil, errors.New("invalid signature")
	}
	out := make([]byte, 64)
	v.R.FillBytes(out[:32])
	v.S.FillBytes(out[32:])
	return out, nil
}
