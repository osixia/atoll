package p11relay

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

const relayed = "a1b2c3d4e5f6"

// bench is a relay and what it was asked to sign.
type bench struct {
	key    *ecdsa.PrivateKey
	keys   []Key
	signed [][]byte
	fails  bool
	s      *server
}

func newBench(t testing.TB) *bench {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{key: key, keys: []Key{{Name: relayed, Public: &key.PublicKey}}}
	b.s = &server{sessions: map[uint64]*session{}, token: Token{Keys: func() []Key { return b.keys }, Sign: func(name string, digest []byte) ([]byte, error) {
		if b.fails || name != relayed {
			return nil, errors.New("refused")
		}
		b.signed = append(b.signed, digest)
		return ecdsa.SignASN1(rand.Reader, key, digest)
	}}}
	return b
}

// message is a call as p11-kit writes it.
func message(id uint32, signature string, body func(w *writer)) []byte {
	w := &writer{}
	w.uint32(id)
	w.raw([]byte(signature))
	if body != nil {
		body(w)
	}
	return w.b
}

// call makes the call id with its own signature, and gives its result and
// the values of the answer.
func (b *bench) call(t testing.TB, id uint32, body func(w *writer)) (uint64, *reader) {
	t.Helper()
	answer, err := b.s.handle(message(id, calls[id].request, body))
	if err != nil {
		t.Fatalf("call %d: %v", id, err)
	}
	r := &reader{b: answer}
	got, signature := r.uint32(), string(r.raw())
	if got == 0 {
		return r.ulong(), nil
	}
	if got != id || signature != calls[id].response {
		t.Fatalf("call %d: answer %d %q", id, got, signature)
	}
	return ok, r
}

func (b *bench) open(t testing.TB) uint64 {
	t.Helper()
	result, r := b.call(t, 10, func(w *writer) { w.ulong(slot); w.ulong(4) })
	if result != ok {
		t.Fatalf("session: %#x", result)
	}
	return r.ulong()
}

// private finds the private key named name.
func (b *bench) private(t testing.TB, session uint64, name string) []uint64 {
	t.Helper()
	result, _ := b.call(t, 26, func(w *writer) {
		w.ulong(session)
		w.uint32(2)
		w.uint32(attrClass)
		w.byte(1)
		w.uint32(8)
		w.ulong(classPrivate)
		w.uint32(attrLabel)
		w.byte(1)
		w.uint32(uint32(len(name)))
		w.raw([]byte(name))
	})
	if result != ok {
		t.Fatalf("search: %#x", result)
	}
	_, r := b.call(t, 27, func(w *writer) { w.ulong(session); w.uint32(8) })
	r.byte()
	list := make([]uint64, r.uint32())
	for i := range list {
		list[i] = r.ulong()
	}
	if result, _ := b.call(t, 28, func(w *writer) { w.ulong(session) }); result != ok {
		t.Fatalf("end of the search: %#x", result)
	}
	return list
}

func (b *bench) init(t testing.TB, session uint64, mechanism uint32, key uint64) uint64 {
	t.Helper()
	result, _ := b.call(t, 42, func(w *writer) { w.ulong(session); w.uint32(mechanism); w.ulong(key) })
	return result
}

func (b *bench) sign(t testing.TB, session uint64, data []byte) (uint64, []byte) {
	t.Helper()
	result, r := b.call(t, 43, func(w *writer) { w.ulong(session); w.byte(1); w.raw(data); w.uint32(64) })
	if result != ok {
		return result, nil
	}
	return ok, r.array()
}

func (b *bench) verify(t testing.TB, digest, signature []byte) {
	t.Helper()
	if len(signature) != 64 || !ecdsa.Verify(&b.key.PublicKey, digest, new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatalf("signature %x", signature)
	}
}

func TestSignADigest(t *testing.T) {
	b := newBench(t)
	session := b.open(t)
	if list := b.private(t, session, "autre"); len(list) != 0 {
		t.Fatalf("another name: %v", list)
	}
	list := b.private(t, session, relayed)
	if len(list) != 1 {
		t.Fatalf("%d keys", len(list))
	}
	text := []byte("poignée de main")
	digest := sha256.Sum256(text)
	if r := b.init(t, session, ecdsaRaw, list[0]); r != ok {
		t.Fatalf("%#x", r)
	}
	r, signature := b.sign(t, session, digest[:])
	if r != ok {
		t.Fatalf("%#x", r)
	}
	b.verify(t, digest[:], signature)
	// Hashed here, in parts: osixia-atoll-agent gets the digest alone.
	if r := b.init(t, session, ecdsaSHA256, list[0]); r != ok {
		t.Fatalf("%#x", r)
	}
	for _, part := range [][]byte{text[:4], text[4:]} {
		if r, _ := b.call(t, 44, func(w *writer) { w.ulong(session); w.byte(1); w.raw(part) }); r != ok {
			t.Fatalf("part: %#x", r)
		}
	}
	result, answer := b.call(t, 45, func(w *writer) { w.ulong(session); w.uint32(64) })
	if result != ok {
		t.Fatalf("%#x", result)
	}
	b.verify(t, digest[:], answer.array())
	if len(b.signed) != 2 || !bytes.Equal(b.signed[1], digest[:]) {
		t.Fatalf("asked: %x", b.signed)
	}
}

// Nothing but the digest of SHA-256, by a private key there now.
func TestRefusedToSign(t *testing.T) {
	b := newBench(t)
	session := b.open(t)
	key := b.private(t, session, relayed)[0]
	digest := sha256.Sum256(nil)
	if r, _ := b.sign(t, session, digest[:]); r != operationNotStarted {
		t.Errorf("without a key: %#x", r)
	}
	for _, size := range []int{0, 20, 31, 33, 48, 64, 1000} {
		if r := b.init(t, session, ecdsaRaw, key); r != ok {
			t.Fatalf("%#x", r)
		}
		if r, _ := b.sign(t, session, make([]byte, size)); r != dataLenRange {
			t.Errorf("%d bytes: %#x", size, r)
		}
	}
	for _, mechanism := range []uint32{0x1, 0x3, 0xd, 0x1042, 0x1045, 0x1050} {
		if r := b.init(t, session, mechanism, key); r != mechanismInvalid {
			t.Errorf("mechanism %#x: %#x", mechanism, r)
		}
	}
	if r := b.init(t, session, ecdsaRaw, key&^1); r != keyHandleInvalid {
		t.Errorf("public half: %#x", r)
	}
	if r := b.init(t, session+1, ecdsaRaw, key); r != sessionHandleInvalid {
		t.Errorf("unknown session: %#x", r)
	}
	// The key replaced, or gone, between the choice and the signature.
	other := newBench(t)
	for name, keys := range map[string][]Key{"replaced": {{Name: relayed, Public: &other.key.PublicKey}}, "gone": nil} {
		former := b.keys
		if r := b.init(t, session, ecdsaRaw, key); r != ok {
			t.Fatalf("%#x", r)
		}
		b.keys = keys
		if r, _ := b.sign(t, session, digest[:]); r != keyHandleInvalid {
			t.Errorf("%s: %#x", name, r)
		}
		if r := b.init(t, session, ecdsaRaw, key); r != keyHandleInvalid {
			t.Errorf("%s: its former handle: %#x", name, r)
		}
		b.keys = former
	}
	if len(b.signed) != 0 {
		t.Fatalf("asked: %x", b.signed)
	}
	b.fails = true
	b.init(t, session, ecdsaRaw, key)
	if r, _ := b.sign(t, session, digest[:]); r != deviceError {
		t.Errorf("refused by the agent: %#x", r)
	}
}

// Every other operation of PKCS #11 is refused, unread: making, importing,
// reading or using a key otherwise, and a PIN.
func TestOnlyTheCallsServed(t *testing.T) {
	b := newBench(t)
	for id := range uint32(120) {
		if _, served := calls[id]; served {
			continue
		}
		answer, err := b.s.handle(message(id, "uu", func(w *writer) { w.ulong(1) }))
		if err != nil || !bytes.Equal(answer, failure(functionNotSupported)) {
			t.Fatalf("call %d: %x %v", id, answer, err)
		}
	}
	// The private key has no value to read.
	o := object{b.keys[0], true}
	for _, a := range []uint32{0x11, 0x120, 0x123, 0x124} {
		if o.value(a) != nil {
			t.Errorf("attribute %#x given", a)
		}
	}
	if !bytes.Equal(o.value(attrExtractable), []byte{0}) || !bytes.Equal(o.value(attrSensitive), []byte{1}) {
		t.Error("key said exportable")
	}
}

func TestStrictMessages(t *testing.T) {
	b := newBench(t)
	session := b.open(t)
	for name, m := range map[string][]byte{
		"empty": nil, "short": {0, 0},
		"other signature":  message(10, "u", func(w *writer) { w.ulong(slot) }),
		"values missing":   message(10, "uu", func(w *writer) { w.ulong(slot) }),
		"values too many":  message(11, "u", func(w *writer) { w.ulong(session); w.byte(0) }),
		"length too large": message(43, calls[43].request, func(w *writer) { w.ulong(session); w.byte(1); w.uint32(1 << 30) }),
		"template too long": message(26, calls[26].request, func(w *writer) {
			w.ulong(session)
			w.uint32(maxTemplate + 1)
		}),
	} {
		if _, err := b.s.handle(m); err == nil {
			t.Errorf("%s taken", name)
		}
	}
	for range maxSessions - 1 {
		b.open(t)
	}
	if r, _ := b.call(t, 10, func(w *writer) { w.ulong(slot); w.ulong(4) }); r != sessionCount {
		t.Fatalf("too many sessions: %#x", r)
	}
	for name, header := range map[string][3]uint32{"no code": {0, 0, 8}, "options": {1, maxOptions + 1, 8}, "message": {1, 0, maxMessage + 1}} {
		var h []byte
		for _, v := range header {
			h = binary.BigEndian.AppendUint32(h, v)
		}
		if _, _, err := readCall(bytes.NewReader(append(h, make([]byte, 64)...))); err != errWire {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A bad message closes its connection, not the relay.
func TestServe(t *testing.T) {
	b := newBench(t)
	l, err := net.Listen("unix", t.TempDir()+"/s")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() { _ = b.s.token.Serve(l) }()
	dial := func() net.Conn {
		c, err := net.Dial("unix", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write([]byte{0})
		if _, err := c.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	bad := dial()
	defer bad.Close()
	_ = writeCall(bad, 1, []byte{1, 2, 3})
	if _, err := bad.Read(make([]byte, 1)); err == nil {
		t.Fatal("answered")
	}
	good := dial()
	defer good.Close()
	_ = writeCall(good, 7, message(3, "", nil))
	if code, answer, err := readCall(good); err != nil || code != 7 || !bytes.Contains(answer, []byte(tokenLabel)) {
		t.Fatalf("%d %x %v", code, answer, err)
	}
}

func TestPEM(t *testing.T) {
	block, rest := pem.Decode(PEM(relayed))
	var v struct {
		Description asn1.RawValue
		URI         string `asn1:"utf8"`
	}
	if block == nil || len(rest) != 0 || block.Type != "PKCS#11 PROVIDER URI" {
		t.Fatal("not the address of a key")
	}
	if _, err := asn1.Unmarshal(block.Bytes, &v); err != nil || !strings.Contains(v.URI, "object="+relayed+";") {
		t.Fatalf("%q: %v", v.URI, err)
	}
}

func TestRawSignature(t *testing.T) {
	der := func(r, s *big.Int) []byte {
		b, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if raw, err := rawSignature(der(big.NewInt(1), big.NewInt(2))); err != nil || raw[31] != 1 || raw[63] != 2 {
		t.Fatalf("%x %v", raw, err)
	}
	large := new(big.Int).Lsh(big.NewInt(1), 256)
	for name, b := range map[string][]byte{"empty": nil, "zero": der(big.NewInt(0), big.NewInt(1)), "negative": der(big.NewInt(1), big.NewInt(-1)),
		"large": der(large, big.NewInt(1)), "more": append(der(big.NewInt(1), big.NewInt(1)), 0)} {
		if _, err := rawSignature(b); err == nil {
			t.Errorf("%s taken", name)
		}
	}
}

// Whatever a message holds, the relay neither stops nor signs without a
// signature begun.
func FuzzHandle(f *testing.F) {
	f.Add(message(1, "ayyay", nil))
	for id, c := range calls {
		f.Add(message(id, c.request, func(w *writer) { w.ulong(1); w.ulong(1); w.ulong(1) }))
	}
	f.Fuzz(func(t *testing.T, m []byte) {
		b := newBench(t)
		b.open(t)
		_, _ = b.s.handle(m)
		if len(b.signed) != 0 {
			t.Fatal("signed")
		}
	})
}
