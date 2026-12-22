package uefivars

import (
	"bytes"
	"encoding/binary"
	"os"
	"slices"
	"testing"
	"unicode/utf16"
)

type variable struct {
	name   string
	vendor GUID
	state  byte
	data   []byte
}

// store writes a variable store as OVMF does.
func store(vars ...variable) []byte {
	var body bytes.Buffer
	for _, v := range vars {
		name := utf16.Encode([]rune(v.name + "\x00"))
		h := make([]byte, varHeaderSize)
		binary.LittleEndian.PutUint16(h[0:], startID)
		h[2] = v.state
		binary.LittleEndian.PutUint32(h[4:], 0x27)
		binary.LittleEndian.PutUint32(h[36:], uint32(2*len(name)))
		binary.LittleEndian.PutUint32(h[40:], uint32(len(v.data)))
		copy(h[44:], v.vendor[:])
		body.Write(h)
		for _, u := range name {
			body.Write(binary.LittleEndian.AppendUint16(nil, u))
		}
		body.Write(v.data)
		for body.Len()%4 != 0 {
			body.WriteByte(0xff)
		}
	}
	const headerLength, size = 72, 4096
	raw := bytes.Repeat([]byte{0xff}, headerLength+size)
	copy(raw[16:], systemNVData[:])
	binary.LittleEndian.PutUint64(raw[32:], uint64(len(raw)))
	copy(raw[40:], "_FVH")
	binary.LittleEndian.PutUint16(raw[48:], headerLength)
	copy(raw[headerLength:], authenticatedVars[:])
	binary.LittleEndian.PutUint32(raw[headerLength+16:], size)
	raw[headerLength+20], raw[headerLength+21] = storeFormatted, storeHealthy
	copy(raw[headerLength+storeHeaderSize:], body.Bytes())
	return raw
}

// list is an EFI_SIGNATURE_LIST of X.509 certificates of one size.
func list(certs ...string) []byte {
	size := 16 + len(certs[0])
	out := make([]byte, 28)
	out[0] = 0xa1
	binary.LittleEndian.PutUint32(out[16:], uint32(28+size*len(certs)))
	binary.LittleEndian.PutUint32(out[24:], uint32(size))
	for _, c := range certs {
		out = append(out, make([]byte, 16)...)
		out = append(out, c...)
	}
	return out
}

var (
	pk  = variable{"PK", GlobalVariable, varAdded, list("platform")}
	kek = variable{"KEK", GlobalVariable, varAdded, list("exchange")}
	db  = variable{"db", ImageSecurityDatabase, varAdded, list("ca-2011")}
	dbx = variable{"dbx", ImageSecurityDatabase, varAdded, list("revoked")}
)

func TestChanged(t *testing.T) {
	template := store(kek, pk, db, dbx)
	enabled := variable{"SecureBootEnable", SecureBootEnableDisable, varAdded, []byte{1}}
	standard := variable{"CustomMode", CustomModeEnable, varAdded, []byte{0}}
	deleted := func(v variable) variable { v.state = 0x3c; return v }
	with := func(v variable, data []byte) variable { v.data = data; return v }
	for _, c := range []struct {
		name string
		vars []variable
		want []string
	}{
		{"template", []variable{kek, pk, db, dbx}, nil},
		{"after its first start", []variable{kek, pk, deleted(db), dbx, enabled, deleted(standard), standard, with(db, append(list("ca-2011"), list("ca-2023")...))}, nil},
		{"more revocations", []variable{kek, pk, db, with(dbx, list("revoked", "another"))}, nil},
		{"menu: Secure Boot off", []variable{kek, pk, db, dbx, deleted(enabled), with(enabled, []byte{0})}, []string{"SecureBootEnable"}},
		{"menu: PK deleted", []variable{kek, deleted(pk), db, dbx}, []string{"PK"}},
		{"menu: another PK", []variable{kek, deleted(pk), db, dbx, with(pk, list("mine-123"))}, []string{"PK"}},
		{"menu: db replaced", []variable{kek, pk, deleted(db), dbx, with(db, list("mine-11"))}, []string{"db"}},
		{"menu: dbx emptied", []variable{kek, pk, db, deleted(dbx)}, []string{"dbx"}},
		{"menu: custom mode left on", []variable{kek, pk, db, dbx, with(standard, []byte{1})}, []string{"CustomMode"}},
		{"shim checks off", []variable{kek, pk, db, dbx, {"MokSBState", ShimLock, varAdded, []byte{1}}}, []string{"MokSBState"}},
		{"db not a list", []variable{kek, pk, dbx, with(db, []byte("garbage"))}, []string{"db"}},
		{"in deletion still counts", []variable{kek, pk, db, dbx, {"SecureBootEnable", SecureBootEnableDisable, varInDeletion, []byte{0}}}, []string{"SecureBootEnable"}},
		{"added wins over in deletion", []variable{kek, pk, db, dbx, {"SecureBootEnable", SecureBootEnableDisable, varInDeletion, []byte{0}}, enabled}, nil},
	} {
		got, err := Changed(store(c.vars...), template)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if _, err := Changed(template, store(kek, db, dbx)); err == nil {
		t.Error("template without PK accepted")
	}
}

func TestParseRefuses(t *testing.T) {
	good := store(pk)
	for name, change := range map[string]func([]byte) []byte{
		"short":           func(b []byte) []byte { return b[:40] },
		"no volume":       func(b []byte) []byte { b[40] = 'X'; return b },
		"other volume":    func(b []byte) []byte { b[16] ^= 1; return b },
		"header past end": func(b []byte) []byte { binary.LittleEndian.PutUint16(b[48:], 0xfff8); return b },
		"plain store":     func(b []byte) []byte { b[72] ^= 1; return b },
		"store too large": func(b []byte) []byte { binary.LittleEndian.PutUint32(b[72+16:], 1<<30); return b },
		"name past end":   func(b []byte) []byte { binary.LittleEndian.PutUint32(b[100+36:], 1<<20); return b },
		"odd name":        func(b []byte) []byte { binary.LittleEndian.PutUint32(b[100+36:], 5); return b },
		"data past end":   func(b []byte) []byte { binary.LittleEndian.PutUint32(b[100+40:], 1<<31); return b },
		"name unended":    func(b []byte) []byte { b[100+60+4] = 'X'; return b },
	} {
		if _, err := Parse(change(slices.Clone(good))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if s, err := Parse(good); err != nil || len(s) != 1 {
		t.Fatalf("%v %v", s, err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(store(kek, pk, db, dbx))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if s, err := Parse(raw); err == nil {
			for _, data := range s {
				_, _ = signatures(data)
			}
		}
	})
}

// The templates of the distribution keep their own keys.
func TestDistributionTemplates(t *testing.T) {
	for _, path := range []string{"/usr/share/OVMF/OVMF_VARS_4M.ms.fd", "/usr/share/AAVMF/AAVMF_VARS.ms.fd"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Logf("%s: %v", path, err)
			continue
		}
		if changed, err := Changed(raw, raw); err != nil || len(changed) != 0 {
			t.Errorf("%s: %v %v", path, changed, err)
		}
	}
}
