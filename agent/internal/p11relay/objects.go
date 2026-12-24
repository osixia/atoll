package p11relay

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"hash/fnv"
	"log"
)

// The attributes the token knows; the others are said missing.
const (
	attrClass         = 0x000
	attrToken         = 0x001
	attrPrivate       = 0x002
	attrLabel         = 0x003
	attrKeyType       = 0x100
	attrID            = 0x102
	attrSensitive     = 0x103
	attrSign          = 0x108
	attrVerify        = 0x10a
	attrExtractable   = 0x162
	attrLocal         = 0x163
	attrNeverExported = 0x164
	attrModifiable    = 0x170
	attrECParams      = 0x180
	attrECPoint       = 0x181
	attrAlwaysAuth    = 0x202
	attrMechanisms    = 0x40000600
	classPublic       = 2
	classPrivate      = 3
	keyTypeEC         = 3
	// arrayAttribute marks the attributes made of attributes, never of a key
	// of the token: nothing here reads them.
	arrayAttribute = 0x40000000
)

// kind of the value of an attribute on the wire (rpc-attribute.c).
type kind int

const (
	kindBytes kind = iota
	kindByte
	kindULong
	kindMechanisms
	kindArray
)

func kindOf(attribute uint32) kind {
	switch attribute {
	case 0x001, 0x002, 0x086, 0x103, 0x104, 0x105, 0x106, 0x107, 0x108, 0x109, 0x10a, 0x10b, 0x10c, 0x162, 0x163, 0x164, 0x165, 0x170, 0x171, 0x202, 0x210, 0x633, 0x634:
		return kindByte
	case 0x000, 0x080, 0x087, 0x100, 0x121, 0x133, 0x134, 0x160, 0x161, 0x166, 0x61d:
		return kindULong
	case attrMechanisms:
		return kindMechanisms
	}
	if attribute&arrayAttribute != 0 {
		return kindArray
	}
	return kindBytes
}

// object is a key as an object of the token: its private or public half.
type object struct {
	key     Key
	private bool
}

// handle names an object by what it is, so that a handle found does not
// come to name the key of another network.
func (o object) handle() uint64 {
	h := fnv.New64a()
	h.Write([]byte(o.key.Name))
	point, _ := o.key.Public.Bytes()
	h.Write(point)
	v := h.Sum64() &^ 1 >> 1 &^ 1
	if o.private {
		v |= 1
	}
	return v | 2
}

func (s *server) objects() []object {
	var list []object
	for _, k := range s.token.Keys() {
		list = append(list, object{k, true}, object{k, false})
	}
	return list
}

func (s *server) object(handle uint64) (object, bool) {
	for _, o := range s.objects() {
		if o.handle() == handle {
			return o, true
		}
	}
	return object{}, false
}

func boolean(v bool) []byte {
	if v {
		return []byte{1}
	}
	return []byte{0}
}

func number(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

// p256 is the curve of the keys, by its name in DER.
var p256 = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}

// value is an attribute of o as written on the wire, nil when it has none.
func (o object) value(attribute uint32) []byte {
	switch attribute {
	case attrClass:
		if o.private {
			return number(classPrivate)
		}
		return number(classPublic)
	case attrToken:
		return boolean(true)
	case attrPrivate, attrModifiable, attrAlwaysAuth:
		return boolean(false)
	case attrLabel:
		return []byte(o.key.Name)
	case attrID:
		id := sha256.Sum256([]byte(o.key.Name))
		return id[:16]
	case attrKeyType:
		return number(keyTypeEC)
	case attrECParams:
		return p256
	case attrECPoint:
		point, err := o.key.Public.Bytes()
		if err != nil || len(point) != 65 {
			return nil
		}
		return append([]byte{0x04, 65}, point...)
	case attrSign:
		return boolean(o.private)
	case attrVerify:
		return boolean(!o.private)
	}
	if o.private {
		switch attribute {
		case attrSensitive, attrLocal, attrNeverExported:
			return boolean(true)
		case attrExtractable:
			return boolean(false)
		case attrMechanisms:
			return append(number(ecdsaRaw), number(ecdsaSHA256)...)
		}
	}
	return nil
}

// attributes answers C_GetAttributeValue: every value whole, the caller
// compares it with its room.
func (s *server) attributes(r *reader, w *writer) uint64 {
	session, handle := s.sessions[r.ulong()], r.ulong()
	n := r.uint32()
	if n > maxTemplate {
		r.bad = true
		return ok
	}
	asked := make([]uint32, n)
	for i := range asked {
		asked[i] = r.uint32()
		if room := r.uint32(); room != 0 && kindOf(asked[i]) == kindArray {
			r.bad = true
		}
	}
	if session == nil {
		return sessionHandleInvalid
	}
	o, found := s.object(handle)
	if !found {
		return objectHandleInvalid
	}
	var result uint64 = ok
	w.uint32(n)
	for _, a := range asked {
		w.uint32(a)
		v := o.value(a)
		if v == nil {
			w.byte(0)
			result = attributeTypeInvalid
			continue
		}
		w.byte(1)
		w.uint32(uint32(len(v)))
		switch kindOf(a) {
		case kindBytes:
			w.raw(v)
		case kindMechanisms:
			w.uint32(uint32(len(v) / 8))
			w.b = append(w.b, v...)
		default:
			w.b = append(w.b, v...)
		}
	}
	w.ulong(result)
	return ok
}

// find starts a search: the objects whose attributes are all those asked.
func (s *server) find(r *reader, _ *writer) uint64 {
	session := s.sessions[r.ulong()]
	n := r.uint32()
	if n > maxTemplate {
		r.bad = true
		return ok
	}
	type want struct {
		attribute uint32
		value     []byte
	}
	template := make([]want, 0, n)
	for range n {
		a := r.uint32()
		if r.byte() != 1 {
			r.bad = true
			return ok
		}
		size := r.uint32()
		var v []byte
		switch kindOf(a) {
		case kindByte:
			v = r.take(1)
		case kindULong:
			v = r.take(8)
		case kindBytes:
			if v = r.raw(); len(v) != int(size) {
				r.bad = true
			}
		default:
			r.bad = true
		}
		if r.bad {
			return ok
		}
		template = append(template, want{a, v})
	}
	if session == nil {
		return sessionHandleInvalid
	}
	if session.finding {
		return operationActive
	}
	session.finding, session.found = true, nil
	for _, o := range s.objects() {
		match := true
		for _, t := range template {
			v := o.value(t.attribute)
			match = match && v != nil && bytes.Equal(v, t.value)
		}
		if match {
			session.found = append(session.found, o.handle())
		}
	}
	return ok
}

func (s *server) findNext(r *reader, w *writer) uint64 {
	session, room := s.sessions[r.ulong()], r.uint32()
	if session == nil {
		return sessionHandleInvalid
	}
	if !session.finding {
		return operationNotStarted
	}
	n := min(int64(room), int64(len(session.found)))
	w.ulongs(session.found[:n], room)
	session.found = session.found[n:]
	return ok
}

func (s *server) findEnd(r *reader, _ *writer) uint64 {
	session := s.sessions[r.ulong()]
	if session == nil {
		return sessionHandleInvalid
	}
	if !session.finding {
		return operationNotStarted
	}
	session.finding, session.found = false, nil
	return ok
}

// signInit starts a signature by a private key, of a digest of SHA-256 or of
// a message hashed here.
func (s *server) signInit(r *reader, _ *writer) uint64 {
	session, mechanism := s.sessions[r.ulong()], r.uint32()
	// Those of ECDSA have no parameter (mechanism_has_no_parameters), nor
	// does the end of a signature; the others are refused, unread.
	switch mechanism {
	case ecdsaRaw, ecdsaSHA256, absent:
	default:
		r.b = nil
		return mechanismInvalid
	}
	handle := r.ulong()
	if session == nil {
		return sessionHandleInvalid
	}
	if mechanism == absent {
		session.signing = nil
		return ok
	}
	o, found := s.object(handle)
	if !found || !o.private {
		return keyHandleInvalid
	}
	session.signing, session.hash = &o.key, nil
	if mechanism == ecdsaSHA256 {
		session.hash = sha256.New()
	}
	return ok
}

// sign signs a digest or a message given at once.
func (s *server) sign(r *reader, w *writer) uint64 {
	session, data, room := s.sessions[r.ulong()], r.array(), r.uint32()
	if r.bad {
		return ok
	}
	return s.signature(session, data, room, w)
}

// signUpdate takes a part of a message to hash.
func (s *server) signUpdate(r *reader, _ *writer) uint64 {
	session, data := s.sessions[r.ulong()], r.array()
	switch {
	case r.bad:
		return ok
	case session == nil:
		return sessionHandleInvalid
	case session.signing == nil || session.hash == nil:
		return operationNotStarted
	}
	session.hash.Write(data)
	return ok
}

func (s *server) signFinal(r *reader, w *writer) uint64 {
	session, room := s.sessions[r.ulong()], r.uint32()
	if session != nil && session.hash == nil {
		return operationNotStarted
	}
	return s.signature(session, nil, room, w)
}

// signature asks osixia-atoll-agent for the signature of data, or of what
// was hashed then data.
func (s *server) signature(session *session, data []byte, room uint32, w *writer) uint64 {
	if session == nil {
		return sessionHandleInvalid
	}
	if session.signing == nil {
		return operationNotStarted
	}
	if room < 64 {
		// Its size alone, the signature still to come.
		w.byte(0)
		w.uint32(64)
		return ok
	}
	key, hash := *session.signing, session.hash
	session.signing, session.hash = nil, nil
	if hash != nil {
		hash.Write(data)
		data = hash.Sum(nil)
	}
	if len(data) != sha256.Size {
		return dataLenRange
	}
	// The key as it is now: gone, or changed, it signs no more.
	if now, err := s.key(key.Name); err != nil || !now.Public.Equal(key.Public) {
		return keyHandleInvalid
	}
	der, err := s.token.Sign(key.Name, data)
	if err == nil {
		var signature []byte
		if signature, err = rawSignature(der); err == nil {
			w.byte(1)
			w.raw(signature)
			return ok
		}
	}
	log.Printf("signature for %s: %v", key.Name, err)
	return deviceError
}
