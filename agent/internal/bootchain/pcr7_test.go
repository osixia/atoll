package bootchain

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"testing"
	"time"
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
	return startLogOf(Measured{DB: []byte("db"), DBX: dbx, Authorities: [][]byte{[]byte("db entry")}}, twice, otherDigest)
}

func startLogOf(m Measured, twice bool, otherDigest bool) ([]byte, []byte) {
	dbx, authorities := m.DBX, m.Authorities
	l := newTestLog()
	l.add(0, 0x8, []byte("firmware"), nil)
	l.add(0, evNoAction, []byte("StartupLocality"), nil)
	l.add(7, evEFIVariableDriverConfig, variable(globalGUID, "SecureBoot", []byte{1}), nil)
	l.add(7, evEFIVariableDriverConfig, variable(globalGUID, "PK", []byte("pk")), nil)
	l.add(7, evEFIVariableDriverConfig, variable(imageDBGUID, "db", m.DB), nil)
	var digest []byte
	if otherDigest {
		sum := sha256.Sum256(dbx)
		digest = sum[:]
	}
	l.add(7, evEFIVariableDriverConfig, variable(imageDBGUID, "dbx", dbx), digest)
	if twice {
		l.add(7, evEFIVariableDriverConfig, variable(imageDBGUID, "dbx", dbx), nil)
	}
	l.add(7, 0x4, []byte{0, 0, 0, 0}, nil)
	l.add(4, 0x80000003, []byte("systemd-boot"), nil)
	for _, a := range authorities {
		l.add(7, evEFIVariableAuthority, variable(imageDBGUID, "db", a), nil)
	}
	var pcr [32]byte
	events, _ := parseEventLog(l.b.Bytes())
	for _, e := range events {
		if e.pcr == 7 && e.kind != evNoAction {
			pcr = sha256.Sum256(append(pcr[:], e.sha256...))
		}
	}
	return l.b.Bytes(), pcr[:]
}

// NextPCR7 is the PCR 7 of a start with next as dbx, all else the same, and
// the dbx measured now.
func NextPCR7(log, now, next []byte) ([]byte, []byte, error) {
	s, err := ReadStart(log, now)
	if err != nil {
		return nil, nil, err
	}
	m := s.Measured
	m.DBX = next
	pcr7, err := s.PCR7(m)
	return pcr7, s.DBX, err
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
	next := NextJSON(NextLock{Slot: 4, PCR7: d, DB: d, DBX: d})
	meta := `{"tokens":{"0":{"type":"systemd-tpm2","keyslots":["3"],"tpm2-pcrs":[7],"tpm2_pubkey_pcrs":[11],"tpm2_pubkey":"cHVi"},"1":` + string(next) + `}}`
	h, err := ParseHeader([]byte(meta))
	if err != nil || len(h.SignedLocks) != 1 || h.SignedLocks[0].Slot != 3 || h.SignedLocks[0].Key != nil ||
		len(h.Next) != 1 || h.Next[0] != (NextLock{Slot: 4, PCR7: d, DB: d, DBX: d}) || len(h.NextTokens) != 1 || h.NextTokens[0] != 1 {
		t.Fatalf("%+v %v", h, err)
	}
	bad := `{"tokens":{"1":{"type":"osixia-atoll-next-pcr7","keyslots":[],"slot":40,"pcr7":"` + d + `","db":"` + d + `","dbx":"` + d + `"}}}`
	if _, err := ParseHeader([]byte(bad)); err == nil {
		t.Fatal("slot 40 taken")
	}
}

// testEntry is an entry of db with a certificate of its own.
func testEntry(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Repeat([]byte{0x41}, 16), der...)
}

func testDB(entries ...[]byte) []byte {
	var b []byte
	for _, e := range entries {
		b = append(b, certX509...)
		b = binary.LittleEndian.AppendUint32(b, uint32(28+len(e)))
		b = binary.LittleEndian.AppendUint32(b, 0)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(e)))
		b = append(b, e...)
	}
	return b
}

// Each step of a change of db gives the PCR 7 the log of a start after it
// has: db with both keys, a UKI signed by the new one, then the loader,
// then db with the new key alone. An entry that allows both images is
// measured once.
func TestPCR7OfDB(t *testing.T) {
	a, b := testEntry(t, "a"), testEntry(t, "b")
	dbx := []byte("list")
	steps := []Measured{
		{testDB(a), dbx, Authorities(a, a)},
		{testDB(a, b), dbx, Authorities(a, a)},
		{testDB(a, b), dbx, Authorities(a, b)},
		{testDB(a, b), dbx, Authorities(b, b)},
		{testDB(b), dbx, Authorities(b, b)},
		{testDB(a, b), []byte("other"), Authorities(b, a)},
	}
	if len(steps[0].Authorities) != 1 || len(steps[2].Authorities) != 2 {
		t.Fatal("authorities")
	}
	for i, from := range steps {
		log, now := startLogOf(from, false, false)
		s, err := ReadStart(log, now)
		if err != nil || !s.Equal(from) {
			t.Fatalf("%d: %v", i, err)
		}
		for j, to := range steps {
			_, want := startLogOf(to, false, false)
			if got, err := s.PCR7(to); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%d to %d: %x %x %v", i, j, got, want, err)
			}
		}
	}
}

// Who allowed the images is not guessed: measured otherwise than by an
// entry of db, not at all, or by more entries than a loader and a UKI, a
// start with others is refused, a change of db or dbx alone foreseen still.
func TestPCR7AuthoritiesRefused(t *testing.T) {
	a, b, c := testEntry(t, "a"), testEntry(t, "b"), testEntry(t, "c")
	for name, m := range map[string]Measured{
		"none":            {testDB(a, b), nil, nil},
		"three":           {testDB(a, b, c), nil, [][]byte{a, b, c}},
		"not in db":       {testDB(b), nil, Authorities(a, a)},
		"not an entry":    {testDB(a), nil, [][]byte{[]byte("db entry")}},
		"db not of certs": {[]byte("db"), nil, Authorities(a, a)},
	} {
		log, now := startLogOf(m, false, false)
		s, err := ReadStart(log, now)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		next := m
		next.Authorities = Authorities(b, b)
		if _, err := s.PCR7(next); !errors.Is(err, errUnforeseen) {
			t.Errorf("%s: %v", name, err)
		}
		next = m
		next.DB = testDB(a, b, c)
		_, want := startLogOf(next, false, false)
		if got, err := s.PCR7(next); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: db alone: %v", name, err)
		}
	}
	for name, add := range map[string]func(*testLog){
		"between": func(l *testLog) {
			l.add(7, evEFIVariableAuthority, variable(imageDBGUID, "db", a), nil)
			l.add(7, 0x4, []byte("other"), nil)
			l.add(7, evEFIVariableAuthority, variable(imageDBGUID, "db", b), nil)
		},
		"other variable": func(l *testLog) { l.add(7, evEFIVariableAuthority, variable(globalGUID, "MokList", a), nil) },
		"other digest": func(l *testLog) {
			sum := sha256.Sum256(a)
			l.add(7, evEFIVariableAuthority, variable(imageDBGUID, "db", a), sum[:])
		},
	} {
		l := newTestLog()
		l.add(7, evEFIVariableDriverConfig, variable(imageDBGUID, "db", testDB(a, b)), nil)
		l.add(7, evEFIVariableDriverConfig, variable(imageDBGUID, "dbx", nil), nil)
		add(l)
		events, _ := parseEventLog(l.b.Bytes())
		var digests [][]byte
		for _, e := range events {
			if e.pcr == 7 {
				digests = append(digests, e.sha256)
			}
		}
		s, err := ReadStart(l.b.Bytes(), replay(digests))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := s.PCR7(Measured{testDB(a, b), nil, Authorities(b, b)}); !errors.Is(err, errUnforeseen) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// db as a firmware gives it: read whole, or not at all.
func TestDBEntries(t *testing.T) {
	a, b := testEntry(t, "a"), testEntry(t, "b")
	entries, err := DBEntries(testDB(a, b))
	if err != nil || len(entries) != 2 || !HasEntry(entries, a) || !HasEntry(entries, b) || HasEntry(entries, a[:20]) {
		t.Fatalf("%d %v", len(entries), err)
	}
	good := testDB(a)
	for name, bad := range map[string][]byte{
		"short": good[:20], "cut": good[:len(good)-1], "more": append(bytes.Clone(good), 0),
		"another type": append(bytes.Repeat([]byte{1}, 16), good[16:]...), "not a certificate": testDB([]byte("0123456789abcdef not one")),
	} {
		if _, err := DBEntries(bad); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// What a signed lock is bound for, noted while UKIs of two signers are
// there.
func TestParseHeaderSigners(t *testing.T) {
	d := Digest([]byte("x"))
	h, err := ParseHeader([]byte(`{"tokens":{"4":` + string(SignerJSON(SignerLock{Slot: 2, PCR7: d, Signer: d})) + `}}`))
	if err != nil || len(h.Signers) != 1 || h.Signers[0] != (SignerLock{Slot: 2, PCR7: d, Signer: d}) || h.SignerTokens[0] != 4 {
		t.Fatalf("%+v %v", h, err)
	}
	for _, bad := range []SignerLock{{Slot: 40, PCR7: d, Signer: d}, {Slot: 1, PCR7: "x", Signer: d}, {Slot: 1, PCR7: d}} {
		if _, err := ParseHeader([]byte(`{"tokens":{"4":` + string(SignerJSON(bad)) + `}}`)); err == nil {
			t.Errorf("%+v taken", bad)
		}
	}
}
