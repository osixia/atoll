package bootchain

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
	"unicode/utf16"
)

// testLog builds a crypto agile log with SHA-1 and SHA-256 banks: the
// Secure Boot variables measured in PCR 7, dbx as given, a separator, and
// events of other PCRs.
type testLog struct {
	b bytes.Buffer
}

func newTestLog() *testLog {
	l := &testLog{}
	spec := []byte("Spec ID Event03\x00")
	spec = binary.LittleEndian.AppendUint32(spec, 0)
	spec = append(spec, 0, 2, 0, 2)
	spec = binary.LittleEndian.AppendUint32(spec, 2)
	spec = binary.LittleEndian.AppendUint16(spec, 0x0004)
	spec = binary.LittleEndian.AppendUint16(spec, 20)
	spec = binary.LittleEndian.AppendUint16(spec, algSHA256)
	spec = binary.LittleEndian.AppendUint16(spec, 32)
	spec = append(spec, 0)
	binary.Write(&l.b, binary.LittleEndian, uint32(0))
	binary.Write(&l.b, binary.LittleEndian, uint32(evNoAction))
	l.b.Write(make([]byte, 20))
	binary.Write(&l.b, binary.LittleEndian, uint32(len(spec)))
	l.b.Write(spec)
	return l
}

func (l *testLog) add(pcr, kind uint32, data []byte, digest []byte) {
	s1 := sha1.Sum(data)
	s256 := sha256.Sum256(data)
	if digest == nil {
		digest = s256[:]
	}
	binary.Write(&l.b, binary.LittleEndian, pcr)
	binary.Write(&l.b, binary.LittleEndian, kind)
	binary.Write(&l.b, binary.LittleEndian, uint32(2))
	binary.Write(&l.b, binary.LittleEndian, uint16(0x0004))
	l.b.Write(s1[:])
	binary.Write(&l.b, binary.LittleEndian, uint16(algSHA256))
	l.b.Write(digest)
	binary.Write(&l.b, binary.LittleEndian, uint32(len(data)))
	l.b.Write(data)
}

func variable(guid []byte, name string, value []byte) []byte {
	units := utf16.Encode([]rune(name))
	b := append([]byte{}, guid...)
	b = binary.LittleEndian.AppendUint64(b, uint64(len(units)))
	b = binary.LittleEndian.AppendUint64(b, uint64(len(value)))
	for _, u := range units {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return append(b, value...)
}

var globalGUID = []byte{0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}

// startLog is the log of a start with dbx, and PCR 7 as it ends.
func startLog(dbx []byte, twice bool, otherDigest bool) ([]byte, []byte) {
	l := newTestLog()
	l.add(0, 0x8, []byte("firmware"), nil)
	l.add(0, evNoAction, []byte("StartupLocality"), nil)
	l.add(7, evEFIVariableDriverConfig, variable(globalGUID, "SecureBoot", []byte{1}), nil)
	l.add(7, evEFIVariableDriverConfig, variable(globalGUID, "PK", []byte("pk")), nil)
	l.add(7, evEFIVariableDriverConfig, variable(dbxGUID, "db", []byte("db")), nil)
	var digest []byte
	if otherDigest {
		sum := sha256.Sum256(dbx)
		digest = sum[:]
	}
	l.add(7, evEFIVariableDriverConfig, variable(dbxGUID, "dbx", dbx), digest)
	if twice {
		l.add(7, evEFIVariableDriverConfig, variable(dbxGUID, "dbx", dbx), nil)
	}
	l.add(7, 0x4, []byte{0, 0, 0, 0}, nil)
	l.add(4, 0x80000003, []byte("systemd-boot"), nil)
	l.add(7, 0x800000e0, []byte("db entry"), nil)
	var pcr [32]byte
	events, _ := parseEventLog(l.b.Bytes())
	for _, e := range events {
		if e.pcr == 7 && e.kind != evNoAction {
			pcr = sha256.Sum256(append(pcr[:], e.sha256...))
		}
	}
	return l.b.Bytes(), pcr[:]
}

// The value foreseen is that of the log of a start with the new dbx.
func TestNextPCR7(t *testing.T) {
	log, now := startLog([]byte("old list"), false, false)
	_, want := startLog([]byte("new, longer list"), false, false)
	got, measured, err := NextPCR7(log, now, []byte("new, longer list"))
	if err != nil || !bytes.Equal(got, want) || string(measured) != "old list" {
		t.Fatalf("%x %x %q %v", got, want, measured, err)
	}
	same, _, err := NextPCR7(log, now, []byte("old list"))
	if err != nil || !bytes.Equal(same, now) {
		t.Fatalf("%x %x %v", same, now, err)
	}
}

// Nothing guessed: a log that does not give PCR 7 as it is, dbx measured
// twice or otherwise, a log without SHA-256, a truncated one.
func TestNextPCR7Refused(t *testing.T) {
	log, now := startLog([]byte("old"), false, false)
	twice, nowTwice := startLog([]byte("old"), true, false)
	other, nowOther := startLog([]byte("old"), false, true)
	for name, c := range map[string][2][]byte{
		"other PCR 7":  {log, append([]byte{1}, now[1:]...)},
		"twice":        {twice, nowTwice},
		"other digest": {other, nowOther},
		"truncated":    {log[:len(log)-3], now},
		"empty":        {nil, now},
		"not a log":    {[]byte("not a log at all, but long enough to be read"), now},
	} {
		if _, _, err := NextPCR7(c[0], c[1], []byte("new")); !errors.Is(err, errUnforeseen) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// The signed locks with their public key, and the locks bound beforehand
// to a next PCR 7, by their token.
func TestParseHeaderNextLocks(t *testing.T) {
	d := Digest([]byte("x"))
	next := NextJSON(NextLock{Slot: 4, PCR7: d, DBX: d})
	meta := `{"tokens":{"0":{"type":"systemd-tpm2","keyslots":["3"],"tpm2-pcrs":[7],"tpm2_pubkey_pcrs":[11],"tpm2_pubkey":"cHVi"},"1":` + string(next) + `}}`
	h, err := ParseHeader([]byte(meta))
	if err != nil || len(h.SignedLocks) != 1 || h.SignedLocks[0].Slot != 3 || h.SignedLocks[0].Key != nil ||
		len(h.Next) != 1 || h.Next[0] != (NextLock{Slot: 4, PCR7: d, DBX: d}) || len(h.NextTokens) != 1 || h.NextTokens[0] != 1 {
		t.Fatalf("%+v %v", h, err)
	}
	bad := `{"tokens":{"1":{"type":"osixia-atoll-next-pcr7","keyslots":[],"slot":40,"pcr7":"` + d + `","dbx":"` + d + `"}}}`
	if _, err := ParseHeader([]byte(bad)); err == nil {
		t.Fatal("slot 40 taken")
	}
}
