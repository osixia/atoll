package conntrack

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"syscall"
	"testing"
)

func attr(kind uint16, payload []byte) []byte {
	b := make([]byte, 4, 4+len(payload)+3)
	binary.NativeEndian.PutUint16(b, uint16(4+len(payload)))
	binary.NativeEndian.PutUint16(b[2:], kind)
	b = append(b, payload...)
	return append(b, make([]byte, (4-len(b)%4)%4)...)
}

func nested(kind uint16, parts ...[]byte) []byte {
	return attr(kind|0x8000, bytes.Join(parts, nil))
}

func tuple(kind uint16, src, dst string) []byte {
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	return nested(kind,
		nested(ctaTupleIP, attr(ctaIPv4Src, s[:]), attr(ctaIPv4Dst, d[:])),
		nested(2, attr(1, []byte{17}), attr(2, []byte{0x30, 0x39}), attr(3, []byte{0, 53})))
}

func message(seq uint32, kind, flags uint16, payload []byte) []byte {
	b := make([]byte, syscall.NLMSG_HDRLEN, syscall.NLMSG_HDRLEN+len(payload))
	binary.NativeEndian.PutUint32(b, uint32(syscall.NLMSG_HDRLEN+len(payload)))
	binary.NativeEndian.PutUint16(b[4:], kind)
	binary.NativeEndian.PutUint16(b[6:], flags)
	binary.NativeEndian.PutUint32(b[8:], seq)
	return append(b, payload...)
}

func entry(seq uint32, origSrc, origDst, replySrc, replyDst string, extra ...[]byte) []byte {
	payload := append([]byte{syscall.AF_INET, 0, 0, 0}, tuple(ctaTupleOrig, origSrc, origDst)...)
	payload = append(payload, tuple(ctaTupleRep, replySrc, replyDst)...)
	for _, e := range extra {
		payload = append(payload, e...)
	}
	return message(seq, subsys<<8|msgNew, syscall.NLM_F_MULTI, payload)
}

func ack(seq uint32, errno syscall.Errno) []byte {
	b := make([]byte, 4+syscall.NLMSG_HDRLEN)
	binary.NativeEndian.PutUint32(b, uint32(-int32(errno)))
	return message(seq, syscall.NLMSG_ERROR, 0, b)
}

// table is a fake kernel: a table of entries, each named by the
// attributes a deletion gives (original tuple and zone), dumped in one
// datagram, deleted on request.
type table struct {
	entries   []fakeEntry
	pending   [][]byte
	deleted   [][]byte
	dumps     int
	interrupt int
	gone      bool
}

type fakeEntry struct {
	key  []byte
	dump func(seq uint32) []byte
}

func newEntry(origSrc, origDst, replySrc, replyDst string, zone ...byte) fakeEntry {
	key := tuple(ctaTupleOrig, origSrc, origDst)
	var extra [][]byte
	if len(zone) > 0 {
		z := attr(ctaZone, zone)
		key = append(key, z...)
		extra = append(extra, z)
	}
	return fakeEntry{key: key, dump: func(seq uint32) []byte { return entry(seq, origSrc, origDst, replySrc, replyDst, extra...) }}
}

func (t *table) send(b []byte) error {
	m, err := syscall.ParseNetlinkMessage(b)
	if err != nil || len(m) != 1 || int(m[0].Header.Len) != len(b) {
		panic("malformed request")
	}
	h := m[0].Header
	if m[0].Data[0] != syscall.AF_INET {
		panic("not IPv4")
	}
	switch h.Type {
	case subsys<<8 | msgGet:
		if h.Flags != syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP {
			panic("dump flags")
		}
		t.dumps++
		var out []byte
		for _, e := range t.entries {
			out = append(out, e.dump(h.Seq)...)
		}
		flags := uint16(syscall.NLM_F_MULTI)
		if t.interrupt > 0 {
			t.interrupt--
			flags |= nlmDumpIntr
		}
		t.pending = append(t.pending, append(out, message(h.Seq, syscall.NLMSG_DONE, flags, make([]byte, 4))...))
	case subsys<<8 | msgDelete:
		if h.Flags != syscall.NLM_F_REQUEST|syscall.NLM_F_ACK {
			panic("delete flags")
		}
		key := m[0].Data[nfgenLen:]
		t.deleted = append(t.deleted, key)
		for i, e := range t.entries {
			if bytes.Equal(e.key, key) {
				t.entries = append(t.entries[:i], t.entries[i+1:]...)
				t.pending = append(t.pending, ack(h.Seq, 0))
				return nil
			}
		}
		if t.gone {
			t.pending = append(t.pending, ack(h.Seq, syscall.ENOENT))
			return nil
		}
		panic("deletion of an unknown entry")
	default:
		panic("unexpected request")
	}
	return nil
}

func (t *table) receive() ([]byte, error) {
	if len(t.pending) == 0 {
		return nil, syscall.EAGAIN
	}
	b := t.pending[0]
	t.pending = t.pending[1:]
	return b, nil
}

var islet = []netip.Addr{netip.MustParseAddr("10.203.5.2")}

// The connections of the address are forgotten, whichever direction names
// it, NAT included; the others stay.
func TestForgetSelects(t *testing.T) {
	k := &table{entries: []fakeEntry{
		// Masked by the uplink: the reply names the address of the VM.
		newEntry("10.203.5.2", "198.51.100.7", "198.51.100.7", "10.203.200.2"),
		// Its DNS redirected to its gateway.
		newEntry("10.203.5.2", "9.9.9.9", "10.203.5.1", "10.203.5.2", 0, 3),
		// Reaching it, by its reply only.
		newEntry("192.0.2.9", "10.203.1.7", "10.203.5.2", "192.0.2.9"),
		// Another environment.
		newEntry("10.203.6.2", "198.51.100.7", "198.51.100.7", "10.203.200.2"),
	}}
	if err := forget(k, islet); err != nil {
		t.Fatal(err)
	}
	if len(k.entries) != 1 || len(k.deleted) != 3 || k.dumps != 1 {
		t.Fatalf("left %d, deleted %d, dumps %d", len(k.entries), len(k.deleted), k.dumps)
	}
	if !bytes.Equal(k.entries[0].key, tuple(ctaTupleOrig, "10.203.6.2", "198.51.100.7")) {
		t.Fatal("wrong entry kept")
	}
}

// An interrupted dump is done again; an entry already expired is not an
// error.
func TestForgetInterruptedAndExpired(t *testing.T) {
	k := &table{interrupt: 1, gone: true, entries: []fakeEntry{newEntry("10.203.5.2", "198.51.100.7", "198.51.100.7", "10.203.200.2")}}
	stale := k.entries[0]
	k.entries = append(k.entries, fakeEntry{key: []byte("expired"), dump: func(seq uint32) []byte {
		return entry(seq, "10.203.5.2", "198.51.100.8", "198.51.100.8", "10.203.200.2")
	}})
	if err := forget(k, islet); err != nil {
		t.Fatal(err)
	}
	if k.dumps != 2 {
		t.Fatalf("dumps %d, want a second after the interruption", k.dumps)
	}
	if !bytes.Equal(k.deleted[0], stale.key) {
		t.Fatal("wrong deletion")
	}
}

// A table that keeps being interrupted is an error, never a success.
func TestForgetGivesUp(t *testing.T) {
	k := &table{interrupt: rounds}
	if err := forget(k, islet); err == nil {
		t.Fatal("success without a complete dump")
	}
}

// A malformed entry or an error of the kernel is an error.
func TestForgetRefuses(t *testing.T) {
	bad := entry(2, "10.203.5.2", "198.51.100.7", "198.51.100.7", "10.203.200.2")
	bad = append(bad[:len(bad)-4], 0xff, 0xff, 0, 0)
	for name, reply := range map[string][]byte{
		"malformed": append(bad, message(2, syscall.NLMSG_DONE, 0, make([]byte, 4))...),
		"refused":   ack(2, syscall.EOPNOTSUPP),
	} {
		k := &replay{reply: reply}
		if err := forget(k, islet); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := forget(&replay{}, nil); err != nil {
		t.Fatal(err)
	}
}

type replay struct{ reply []byte }

func (r *replay) send([]byte) error { return nil }
func (r *replay) receive() ([]byte, error) {
	if r.reply == nil {
		return nil, syscall.EAGAIN
	}
	b := r.reply
	r.reply = nil
	return b, nil
}
