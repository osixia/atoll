package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/bootchain"
)

// dbxPayload is the payload of an authenticated write of dbx as
// system-builder makes it, its PKCS #7 left to the firmware: the time, the
// certificate, then the list of SHA-256 of the UKIs named.
func dbxPayload(names ...string) (payload, list []byte) {
	var digests [][]byte
	for _, n := range names {
		d := sha256.Sum256([]byte(n))
		digests = append(digests, d[:])
	}
	return dbxPayloadOf(digests...)
}

func dbxPayloadOf(digests ...[]byte) (payload, list []byte) {
	for i := range digests {
		for j := i + 1; j < len(digests); j++ {
			if bytes.Compare(digests[j], digests[i]) < 0 {
				digests[i], digests[j] = digests[j], digests[i]
			}
		}
	}
	owner := bytes.Repeat([]byte{0x41}, 16)
	list = append([]byte{}, efiCertSHA256...)
	list = binary.LittleEndian.AppendUint32(list, uint32(28+48*len(digests)))
	list = binary.LittleEndian.AppendUint32(list, 0)
	list = binary.LittleEndian.AppendUint32(list, 48)
	for _, d := range digests {
		list = append(append(list, owner...), d...)
	}
	stamp := make([]byte, 16)
	binary.LittleEndian.PutUint16(stamp, 2026)
	stamp[2], stamp[3] = 12, 21
	p7 := []byte("pkcs7 checked by the firmware")
	payload = append(stamp, binary.LittleEndian.AppendUint32(nil, uint32(8+16+len(p7)))...)
	payload = binary.LittleEndian.AppendUint16(payload, 0x0200)
	payload = binary.LittleEndian.AppendUint16(payload, 0x0EF1)
	payload = append(append(append(payload, efiCertTypePKCS7...), p7...), list...)
	return payload, list
}

// fakeFirmware writes dbx as a firmware takes an authenticated write: its
// list kept, unless it is refused or kept otherwise.
type fakeFirmware struct {
	s       diskSeal
	writes  int
	refuse  bool
	instead []byte
}

func (fw *fakeFirmware) write(payload []byte) error {
	fw.writes++
	if fw.refuse {
		return errors.New("invalid argument")
	}
	list, err := decodeDBX(payload)
	if err != nil {
		return err
	}
	if fw.instead != nil {
		list = fw.instead
	}
	return writeDBX(fw.s, list)
}

// dbxFixture: root bound, dbx "old" at this start, the version's dbx
// revoking one UKI; the start confirmed.
func dbxFixture(t *testing.T) (dbxUpdate, *fakeRoot, *fakeFirmware, []byte) {
	s, f := rootFixture(t)
	payload, list := dbxPayload("revoked UKI")
	if err := os.WriteFile(filepath.Join(s.enroll, dbxFile), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	fw := &fakeFirmware{s: s}
	boot := t.TempDir()
	os.WriteFile(filepath.Join(boot, "osixia-atoll-2026.12.0-a.efi"), efiProgram("started"), 0o644)
	os.WriteFile(filepath.Join(boot, "osixia-atoll-2026.11.0-b.efi"), efiProgram("other slot"), 0o644)
	writeVar(s, "StubImageIdentifier", loaderGUID, utf16Name(`\EFI\Linux\osixia-atoll-2026.12.0-a+2-1.efi`))
	u := dbxUpdate{seal: s, boot: boot, written: filepath.Join(t.TempDir(), "dbx-written"),
		confirmed: func(context.Context) (bool, error) { return true, nil }, write: fw.write}
	return u, f, fw, list
}

// nextStart is a start with the dbx the firmware has, its locks settled.
func nextStart(t *testing.T, u dbxUpdate) {
	live, err := u.seal.liveDBX()
	if err != nil {
		t.Fatal(err)
	}
	setStart(t, u.seal, live)
	h, err := u.seal.header(context.Background(), "/dev/vda2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.seal.settleRootLocks(context.Background(), "/dev/vda2", h); err != nil {
		t.Fatal(err)
	}
}

// The dbx of the version, other than the firmware's: root bound to the
// PCR 7 it gives, then written whole; at the start with it, the old lock
// goes, and nothing is written again.
func TestShippedDBXWritten(t *testing.T) {
	u, f, fw, list := dbxFixture(t)
	if err := applyShippedDBX(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	_, want := measuredLog(list)
	if fw.writes != 1 || len(f.signed()) != 2 || len(f.next) != 1 {
		t.Fatalf("%d %+v %v", fw.writes, f.slots, f.next)
	}
	for n, l := range f.signed() {
		if n != 3 && l.pcr7 != ":sha256="+hex.EncodeToString(want) {
			t.Fatalf("%+v", l)
		}
	}
	if b, _ := os.ReadFile(u.written); strings.TrimSpace(string(b)) != bootchain.Digest(list)+" written" {
		t.Fatalf("noted %q", b)
	}
	nextStart(t, u)
	if _, ok := f.slots[3]; ok || len(f.signed()) != 1 || len(f.next) != 0 {
		t.Fatalf("%+v %v", f.slots, f.next)
	}
	if err := applyShippedDBX(context.Background(), u); err != nil || fw.writes != 1 {
		t.Fatalf("%v, %d writes", err, fw.writes)
	}
}

// Nothing to do: no dbx in the version (an older one, or an added
// session), the chain not strengthened, the same list in the firmware.
func TestShippedDBXNothing(t *testing.T) {
	for name, change := range map[string]func(u *dbxUpdate){
		"no file":       func(u *dbxUpdate) { os.Remove(filepath.Join(u.seal.enroll, dbxFile)) },
		"no enroll dir": func(u *dbxUpdate) { u.seal.enroll = filepath.Join(t.TempDir(), "none") },
		"not strengthened": func(u *dbxUpdate) {
			os.WriteFile(filepath.Join(u.seal.efivars, "SecureBoot-"+efiGlobal), []byte{0x27, 0, 0, 0, 0}, 0o644)
		},
		"other keys": func(u *dbxUpdate) { writeVar(u.seal, "db", efiImageDB, []byte("organization db")) },
		"same list": func(u *dbxUpdate) {
			_, list := dbxPayload("revoked UKI")
			setStart(t, u.seal, list)
		},
	} {
		u, f, fw, _ := dbxFixture(t)
		change(&u)
		f.ran = nil
		if err := applyShippedDBX(context.Background(), u); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fw.writes != 0 || len(f.ran) != 0 || len(f.signed()) != 1 {
			t.Fatalf("%s: %d writes, %q", name, fw.writes, f.ran)
		}
		if _, err := os.Stat(u.written); !os.IsNotExist(err) {
			t.Fatalf("%s: noted", name)
		}
	}
}

func writeVar(s diskSeal, name, guid string, v []byte) {
	os.WriteFile(filepath.Join(s.efivars, name+"-"+guid), append([]byte{0x27, 0, 0, 0}, v...), 0o644)
}

// Refused, dbx left as it is and nothing noted, then written at a next
// start once it can be: the start not confirmed yet, PCR 7 not foreseen,
// no key of root, a new key of the PCR 11 policy waiting.
func TestShippedDBXRefusedThenTriedAgain(t *testing.T) {
	for name, change := range map[string]func(u *dbxUpdate, f *fakeRoot) func(){
		"not confirmed": func(u *dbxUpdate, _ *fakeRoot) func() {
			confirmed := u.confirmed
			u.confirmed = func(context.Context) (bool, error) { return false, nil }
			return func() { u.confirmed = confirmed }
		},
		"no log": func(u *dbxUpdate, _ *fakeRoot) func() {
			os.Remove(u.seal.locks.log)
			return func() {}
		},
		"no key of root": func(u *dbxUpdate, _ *fakeRoot) func() {
			b, _ := os.ReadFile(u.seal.locks.key)
			os.Remove(u.seal.locks.key)
			return func() { os.WriteFile(u.seal.locks.key, b, 0o400) }
		},
		"key of the policy waiting": func(u *dbxUpdate, f *fakeRoot) func() {
			f.slots[7] = rootSlot{key: "another key"}
			return func() { delete(f.slots, 7) }
		},
	} {
		u, f, fw, _ := dbxFixture(t)
		undo := change(&u, f)
		if err := applyShippedDBX(context.Background(), u); err == nil {
			t.Fatalf("%s: not refused", name)
		}
		if fw.writes != 0 || len(f.next) != 0 {
			t.Fatalf("%s: %d writes %v", name, fw.writes, f.next)
		}
		if _, err := os.Stat(u.written); !os.IsNotExist(err) {
			t.Fatalf("%s: noted", name)
		}
		undo()
		nextStart(t, u)
		if err := applyShippedDBX(context.Background(), u); err != nil || fw.writes != 1 {
			t.Fatalf("%s: next start: %v, %d writes", name, err, fw.writes)
		}
	}
}

// The firmware refuses the write: noted, the lock added wiped at the next
// start, which does not try it again; another list, with a next version,
// is tried.
func TestShippedDBXRefusedByTheFirmware(t *testing.T) {
	u, f, fw, list := dbxFixture(t)
	fw.refuse = true
	if err := applyShippedDBX(context.Background(), u); err == nil {
		t.Fatal("not said")
	}
	if b, _ := os.ReadFile(u.written); strings.TrimSpace(string(b)) != bootchain.Digest(list)+" refused-by-firmware" {
		t.Fatalf("noted %q", b)
	}
	nextStart(t, u)
	if _, ok := f.slots[3]; !ok || len(f.signed()) != 1 || len(f.next) != 0 {
		t.Fatalf("%+v %v", f.slots, f.next)
	}
	fw.refuse = false
	f.ran = nil
	if err := applyShippedDBX(context.Background(), u); err != nil || fw.writes != 1 || len(f.ran) != 0 {
		t.Fatalf("tried again: %v, %d writes, %q", err, fw.writes, f.ran)
	}
	payload, _ := dbxPayload("revoked UKI", "another revoked UKI")
	os.WriteFile(filepath.Join(u.seal.enroll, dbxFile), payload, 0o644)
	if err := applyShippedDBX(context.Background(), u); err != nil || fw.writes != 2 {
		t.Fatalf("another list: %v, %d writes", err, fw.writes)
	}
}

// The firmware keeps another list: root bound to it, and the list of the
// version not written again at the starts after.
func TestShippedDBXKeptOtherwise(t *testing.T) {
	u, f, fw, list := dbxFixture(t)
	fw.instead = append(append([]byte{}, list...), "merged"...)
	if err := applyShippedDBX(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	nextStart(t, u)
	if _, ok := f.slots[3]; ok || len(f.signed()) != 1 || len(f.next) != 0 {
		t.Fatalf("%+v %v", f.slots, f.next)
	}
	if err := applyShippedDBX(context.Background(), u); err != nil || fw.writes != 1 {
		t.Fatalf("%v, %d writes", err, fw.writes)
	}
}

// A power cut before each step of the binding, or after the write before
// it is noted: root opens at the next start, and the list is written once
// it can be, never twice once the firmware has it.
func TestShippedDBXPowerCut(t *testing.T) {
	for _, cut := range []string{"systemd-cryptenroll --unlock-key-file", "cryptsetup token import"} {
		u, f, fw, _ := dbxFixture(t)
		f.cut = cut
		if err := applyShippedDBX(context.Background(), u); err == nil {
			t.Fatalf("%s: not said", cut)
		}
		f.cut = ""
		nextStart(t, u)
		if _, ok := f.slots[3]; !ok || len(f.next) != 0 || fw.writes != 0 {
			t.Fatalf("%s: %+v %v", cut, f.slots, f.next)
		}
		if err := applyShippedDBX(context.Background(), u); err != nil || fw.writes != 1 {
			t.Fatalf("%s: %v, %d writes", cut, err, fw.writes)
		}
	}
	u, f, fw, _ := dbxFixture(t)
	u.written = filepath.Join(t.TempDir(), "none", "dbx-written")
	if err := applyShippedDBX(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	nextStart(t, u)
	if err := applyShippedDBX(context.Background(), u); err != nil || fw.writes != 1 || len(f.signed()) != 1 {
		t.Fatalf("%v, %d writes, %+v", err, fw.writes, f.slots)
	}
}

// The file of the version, though signed with the tree, is decoded
// strictly.
func TestReadDBXFile(t *testing.T) {
	good, list := dbxPayload("b", "a")
	dir := t.TempDir()
	path := filepath.Join(dir, dbxFile)
	os.WriteFile(path, good, 0o644)
	if p, l, err := readDBXFile(path); err != nil || !bytes.Equal(p, good) || !bytes.Equal(l, list) {
		t.Fatalf("%v", err)
	}
	at := len(good) - len(list)
	for name, bad := range map[string][]byte{
		"empty":       nil,
		"short":       good[:30],
		"trailing":    append(append([]byte{}, good...), 0),
		"no entry":    func() []byte { p, _ := dbxPayload(); return p }(),
		"nanoseconds": func() []byte { b := append([]byte{}, good...); b[8] = 1; return b }(),
		"revision":    func() []byte { b := append([]byte{}, good...); b[21] = 1; return b }(),
		"not PKCS #7": func() []byte { b := append([]byte{}, good...); b[24] ^= 1; return b }(),
		"not SHA-256": func() []byte { b := append([]byte{}, good...); b[at] ^= 1; return b }(),
		"header size": func() []byte { b := append([]byte{}, good...); b[at+20] = 1; return b }(),
		"length beyond": func() []byte {
			b := append([]byte{}, good...)
			binary.LittleEndian.PutUint32(b[16:], uint32(len(b)))
			return b
		}(),
		"twice":     func() []byte { p, _ := dbxPayload("a", "a"); return p }(),
		"too large": append(append([]byte{}, good...), make([]byte, maxDBXFile)...),
	} {
		os.WriteFile(path, bad, 0o644)
		if _, _, err := readDBXFile(path); err == nil {
			t.Fatalf("%s: read", name)
		}
	}
	os.Remove(path)
	other := filepath.Join(dir, "other")
	os.WriteFile(other, good, 0o644)
	os.Symlink(other, path)
	if _, _, err := readDBXFile(path); err == nil {
		t.Fatal("link followed")
	}
}

// The variable is written in one write of its attributes then its
// payload, created when absent (efivarfs replaces the whole variable at
// each write: here, a longer payload over a shorter one).
func TestWriteEFIVariable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dbx-"+efiImageDB)
	for _, payload := range [][]byte{[]byte("first"), []byte("second, longer")} {
		if err := writeEFIVariable(path, dbxAttributes, payload); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(path)
		if !bytes.Equal(b, append([]byte{0x27, 0, 0, 0}, payload...)) {
			t.Fatalf("%q", b)
		}
	}
}

// The locks of root change in one process at a time: lockRoot waits for
// the lock of the file another process holds.
func TestLockRootAcrossProcesses(t *testing.T) {
	s := diskSeal{locks: rootLocks{flock: filepath.Join(t.TempDir(), "root.lock")}}
	other, err := os.OpenFile(s.locks.flock, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	got := make(chan func())
	go func() {
		unlock, err := s.lockRoot()
		if err != nil {
			t.Error(err)
		}
		got <- unlock
	}()
	select {
	case <-got:
		t.Fatal("taken while another process holds it")
	case <-time.After(100 * time.Millisecond):
	}
	other.Close()
	unlock := <-got
	unlock()
	unlock, err = s.lockRoot()
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

// efiProgram is a PE32+ image of one section holding content.
func efiProgram(content string) []byte {
	b := make([]byte, 0x400)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[0x44:], 0x8664)
	binary.LittleEndian.PutUint16(b[0x46:], 1)
	binary.LittleEndian.PutUint16(b[0x54:], 240)
	opt := 0x58
	binary.LittleEndian.PutUint16(b[opt:], 0x20b)
	binary.LittleEndian.PutUint32(b[opt+32:], 0x1000)
	binary.LittleEndian.PutUint32(b[opt+36:], 0x200)
	binary.LittleEndian.PutUint32(b[opt+56:], 0x2000)
	binary.LittleEndian.PutUint32(b[opt+60:], 0x200)
	binary.LittleEndian.PutUint16(b[opt+68:], 10)
	binary.LittleEndian.PutUint32(b[opt+108:], 16)
	sec := opt + 240
	copy(b[sec:], ".text")
	binary.LittleEndian.PutUint32(b[sec+8:], 0x200)
	binary.LittleEndian.PutUint32(b[sec+12:], 0x1000)
	binary.LittleEndian.PutUint32(b[sec+16:], 0x200)
	binary.LittleEndian.PutUint32(b[sec+20:], 0x200)
	copy(b[0x200:], content)
	return b
}

func utf16Name(s string) []byte {
	var b []byte
	for _, c := range s + "\x00" {
		b = binary.LittleEndian.AppendUint16(b, uint16(c))
	}
	return b
}

func authenticode(t *testing.T, path string) []byte {
	b, _ := os.ReadFile(path)
	d, err := bootchain.Authenticode(b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A list that revokes the UKI of this start is refused, nothing written
// nor bound, at each start; one that revokes the UKI of the other slot is
// written.
func TestShippedDBXKeepsTheStartedUKI(t *testing.T) {
	u, f, fw, _ := dbxFixture(t)
	started := authenticode(t, filepath.Join(u.boot, "osixia-atoll-2026.12.0-a.efi"))
	other := authenticode(t, filepath.Join(u.boot, "osixia-atoll-2026.11.0-b.efi"))
	payload, _ := dbxPayloadOf(other, started)
	os.WriteFile(filepath.Join(u.seal.enroll, dbxFile), payload, 0o644)
	f.ran = nil
	for start := 0; start < 2; start++ {
		if err := applyShippedDBX(context.Background(), u); err == nil || !strings.Contains(err.Error(), "revokes the UKI of this start") {
			t.Fatalf("not refused: %v", err)
		}
		if fw.writes != 0 || len(f.ran) != 0 || len(f.signed()) != 1 {
			t.Fatalf("%d writes, %q", fw.writes, f.ran)
		}
	}
	payload, _ = dbxPayloadOf(other)
	os.WriteFile(filepath.Join(u.seal.enroll, dbxFile), payload, 0o644)
	if err := applyShippedDBX(context.Background(), u); err != nil || fw.writes != 1 {
		t.Fatalf("%v, %d writes", err, fw.writes)
	}
}

// The UKI of this start told by systemd-boot when systemd-stub does not;
// not told, not found or not read: refused, nothing written.
func TestShippedDBXStartedUKIUnknown(t *testing.T) {
	stub := "StubImageIdentifier-" + loaderGUID
	for name, change := range map[string]func(u dbxUpdate){
		"by systemd-boot": func(u dbxUpdate) {
			os.Remove(filepath.Join(u.seal.efivars, stub))
			writeVar(u.seal, "LoaderEntrySelected", loaderGUID, utf16Name("osixia-atoll-2026.12.0-a.efi"))
		},
		"not told": func(u dbxUpdate) { os.Remove(filepath.Join(u.seal.efivars, stub)) },
		"other dir": func(u dbxUpdate) {
			writeVar(u.seal, "StubImageIdentifier", loaderGUID, utf16Name(`\EFI\other\osixia-atoll-2026.12.0-a.efi`))
		},
		"climbing": func(u dbxUpdate) {
			writeVar(u.seal, "StubImageIdentifier", loaderGUID, utf16Name(`\EFI\Linux\..\x.efi`))
		},
		"not UTF-16": func(u dbxUpdate) { writeVar(u.seal, "StubImageIdentifier", loaderGUID, []byte("abc")) },
		"absent":     func(u dbxUpdate) { os.Remove(filepath.Join(u.boot, "osixia-atoll-2026.12.0-a.efi")) },
		"not a PE": func(u dbxUpdate) {
			os.WriteFile(filepath.Join(u.boot, "osixia-atoll-2026.12.0-a.efi"), []byte("MZ"), 0o644)
		},
	} {
		u, f, fw, _ := dbxFixture(t)
		change(u)
		f.ran = nil
		err := applyShippedDBX(context.Background(), u)
		if name == "by systemd-boot" {
			if err != nil || fw.writes != 1 {
				t.Fatalf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || fw.writes != 0 || len(f.ran) != 0 {
			t.Fatalf("%s: %v, %d writes, %q", name, err, fw.writes, f.ran)
		}
	}
}
