package p11relay

import (
	"encoding/binary"
	"errors"
	"io"
)

// The RPC of p11-kit (p11-kit/rpc-message.h, rpc-transport.c), of which
// p11-kit-client.so of the image is the other end: a byte of version from
// each side, then calls, each a header of three big-endian 32-bit numbers
// (code, size of the options, size of the message), the options, ignored,
// and the message: the number of the call, its signature, its values.

// maxMessage bounds a message: a template, or a message to sign.
const maxMessage = 16 << 10

// maxOptions bounds the options, the name of the module.
const maxOptions = 256

// absent is the length of a missing array.
const absent = 0xffffffff

var errWire = errors.New("invalid PKCS #11 message")

// readCall reads a call: its code, to give back, and its message.
func readCall(r io.Reader) (code uint32, message []byte, err error) {
	var header [12]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	code = binary.BigEndian.Uint32(header[:])
	options, size := binary.BigEndian.Uint32(header[4:]), binary.BigEndian.Uint32(header[8:])
	if code == 0 || options > maxOptions || size > maxMessage {
		return 0, nil, errWire
	}
	data := make([]byte, options+size)
	if _, err := io.ReadFull(r, data); err != nil {
		return 0, nil, err
	}
	return code, data[options:], nil
}

// writeCall answers the call of that code.
func writeCall(w io.Writer, code uint32, message []byte) error {
	b := make([]byte, 0, 12+len(message))
	b = binary.BigEndian.AppendUint32(b, code)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint32(b, uint32(len(message)))
	_, err := w.Write(append(b, message...))
	return err
}

// reader reads the values of a message; after a failure, every value is
// zero and bad is set.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n > len(r.b) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) byte() byte {
	if v := r.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (r *reader) uint32() uint32 {
	if v := r.take(4); v != nil {
		return binary.BigEndian.Uint32(v)
	}
	return 0
}

func (r *reader) ulong() uint64 {
	if v := r.take(8); v != nil {
		return binary.BigEndian.Uint64(v)
	}
	return 0
}

// raw is a length and its bytes, nil when absent.
func (r *reader) raw() []byte {
	n := r.uint32()
	if n == absent {
		return nil
	}
	if n > maxMessage {
		r.bad = true
		return nil
	}
	return r.take(int(n))
}

// array is an array of bytes given as an argument: it must hold its bytes.
func (r *reader) array() []byte {
	if r.byte() != 1 {
		r.bad = true
		return nil
	}
	return r.raw()
}

// done tells whether the message was read whole, without failure.
func (r *reader) done() bool { return !r.bad && len(r.b) == 0 }

// writer writes the values of a message.
type writer struct{ b []byte }

func (w *writer) byte(v byte)     { w.b = append(w.b, v) }
func (w *writer) uint32(v uint32) { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *writer) ulong(v uint64)  { w.b = binary.BigEndian.AppendUint64(w.b, v) }
func (w *writer) raw(v []byte)    { w.uint32(uint32(len(v))); w.b = append(w.b, v...) }

// text is a string padded with spaces to size.
func (w *writer) text(s string, size int) {
	v := make([]byte, size)
	for i := range v {
		v[i] = ' '
	}
	copy(v, s)
	w.raw(v)
}

func (w *writer) version(major, minor byte) { w.b = append(w.b, major, minor) }

// ulongs answers a list asked with room for room of them: its length alone
// without room enough.
func (w *writer) ulongs(list []uint64, room uint32) {
	if int64(room) < int64(len(list)) {
		w.byte(0)
		w.uint32(uint32(len(list)))
		return
	}
	w.byte(1)
	w.uint32(uint32(len(list)))
	for _, v := range list {
		w.ulong(v)
	}
}
