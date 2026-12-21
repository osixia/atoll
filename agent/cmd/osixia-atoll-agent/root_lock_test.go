package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/osixia/atoll/agent/internal/bootchain"
)

// fakeRoot is the LUKS2 header of root once its volume key is renewed: its
// key slots, each a lock bound to PCR 7 alone ("bare"), a lock of the
// signed policy (its PCR 7 value and public key) or a key file's content,
// and the tokens of the locks bound beforehand.
type fakeRoot struct {
	slots map[int]rootSlot
	next  map[int]string // token id: its JSON
	cut   string
	ran   []string
}

type rootSlot struct {
	bare      bool
	pcr7, key string // a lock of the signed policy
	file      string // a key file's content
}

func (f *fakeRoot) free() int {
	for n := 0; ; n++ {
		if _, ok := f.slots[n]; !ok {
			return n
		}
	}
}

func (f *fakeRoot) dump() []byte {
	tokens := map[string]any{}
	keyslots := map[string]any{}
	for n, s := range f.slots {
		keyslots[fmt.Sprint(n)] = map[string]any{"type": "luks2"}
		switch {
		case s.bare:
			tokens[fmt.Sprint(10+n)] = map[string]any{"type": "systemd-tpm2", "keyslots": []string{fmt.Sprint(n)}, "tpm2-pcrs": []int{7}}
		case s.key != "":
			tokens[fmt.Sprint(10+n)] = map[string]any{"type": "systemd-tpm2", "keyslots": []string{fmt.Sprint(n)}, "tpm2-pcrs": []int{7},
				"tpm2_pubkey_pcrs": []int{11}, "tpm2_pubkey": base64.StdEncoding.EncodeToString([]byte(s.key))}
		}
	}
	for id, j := range f.next {
		tokens[fmt.Sprint(id)] = json.RawMessage(j)
	}
	b, _ := json.Marshal(map[string]any{"tokens": tokens, "keyslots": keyslots, "digests": map[string]any{"0": keyDigest("renewed")}})
	return b
}

func (f *fakeRoot) run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	if f.cut != "" && strings.HasPrefix(line, f.cut) {
		return nil, errors.New("power cut")
	}
	f.ran = append(f.ran, line)
	switch {
	case name == "cryptsetup" && args[0] == "luksDump":
		return f.dump(), nil
	case name == "cryptsetup" && args[0] == "open":
		var slot int
		fmt.Sscanf(flagValue(args, "--key-slot"), "%d", &slot)
		if s, ok := f.slots[slot]; ok && s.file != "" && s.file == readKey(flagValue(args, "--key-file")) {
			return nil, nil
		}
		return nil, errors.New("no key")
	case name == "cryptsetup" && args[0] == "luksAddKey":
		if !strings.Contains(line, "--token-only") || !f.hasBare() {
			return nil, errors.New("no lock opens")
		}
		f.slots[f.free()] = rootSlot{file: readKey(args[len(args)-1])}
	case name == "cryptsetup" && args[0] == "token" && args[1] == "import":
		if strings.Contains(string(stdin), bootchain.NextToken) {
			f.next[f.freeToken()] = string(stdin)
		}
	case name == "cryptsetup" && args[0] == "token" && args[1] == "remove":
		var id int
		fmt.Sscanf(args[3], "%d", &id)
		delete(f.next, id)
	case name == "systemd-cryptenroll" && strings.HasPrefix(args[0], "--wipe-slot="):
		var slot int
		fmt.Sscanf(args[0], "--wipe-slot=%d", &slot)
		delete(f.slots, slot)
	case name == "systemd-cryptenroll":
		// The system in its course opens the lock bound to PCR 7 alone, or
		// the key of root; never a lock of the signed policy.
		if file := flagValue(args, "--unlock-key-file"); file != "" {
			if !f.opens(readKey(file)) {
				return nil, errors.New("key file opens nothing")
			}
		} else if !f.hasBare() {
			return nil, errors.New("no TPM lock opens in the system")
		}
		pcrs := flagValue(args, "--tpm2-pcrs")
		if public := flagValue(args, "--tpm2-public-key"); public != "" {
			b, _ := os.ReadFile(public)
			block, _ := pem.Decode(b)
			f.slots[f.free()] = rootSlot{pcr7: strings.TrimPrefix(pcrs, "7"), key: string(block.Bytes)}
		} else {
			f.slots[f.free()] = rootSlot{bare: true}
		}
	}
	return nil, nil
}

func (f *fakeRoot) freeToken() int {
	for n := 20; ; n++ {
		if _, ok := f.next[n]; !ok {
			return n
		}
	}
}

func (f *fakeRoot) hasBare() bool {
	for _, s := range f.slots {
		if s.bare {
			return true
		}
	}
	return false
}

func (f *fakeRoot) opens(key string) bool {
	for _, s := range f.slots {
		if s.file != "" && s.file == key {
			return true
		}
	}
	return false
}

// signed are the locks of the signed policy: PCR 7 ("" for its value at
// the enrollment) and DER key.
func (f *fakeRoot) signed() map[int]rootSlot {
	out := map[int]rootSlot{}
	for n, s := range f.slots {
		if s.key != "" {
			out[n] = s
		}
	}
	return out
}

// measuredLog is a log of the measurements of a start with dbx, and PCR 7
// as it ends.
func measuredLog(dbx []byte) ([]byte, []byte) {
	var b bytes.Buffer
	w := func(v any) { binary.Write(&b, binary.LittleEndian, v) }
	spec := []byte("Spec ID Event03\x00")
	spec = binary.LittleEndian.AppendUint32(spec, 0)
	spec = append(spec, 0, 2, 0, 2)
	spec = binary.LittleEndian.AppendUint32(spec, 1)
	spec = binary.LittleEndian.AppendUint16(spec, 0x000b)
	spec = binary.LittleEndian.AppendUint16(spec, 32)
	spec = append(spec, 0)
	w(uint32(0))
	w(uint32(3))
	b.Write(make([]byte, 20))
	w(uint32(len(spec)))
	b.Write(spec)
	var pcr [32]byte
	add := func(data []byte) {
		sum := sha256.Sum256(data)
		w(uint32(7))
		w(uint32(0x80000001))
		w(uint32(1))
		w(uint16(0x000b))
		b.Write(sum[:])
		w(uint32(len(data)))
		b.Write(data)
		pcr = sha256.Sum256(append(pcr[:], sum[:]...))
	}
	variable := func(guid []byte, name string, value []byte) []byte {
		units := utf16.Encode([]rune(name))
		v := append([]byte{}, guid...)
		v = binary.LittleEndian.AppendUint64(v, uint64(len(units)))
		v = binary.LittleEndian.AppendUint64(v, uint64(len(value)))
		for _, u := range units {
			v = binary.LittleEndian.AppendUint16(v, u)
		}
		return append(v, value...)
	}
	imageDB := []byte{0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f}
	add(variable(imageDB, "db", []byte("db-list")))
	add(variable(imageDB, "dbx", dbx))
	return b.Bytes(), pcr[:]
}

// rootFixture: root renewed and bound to the signed UKI under the key of
// the tree, with its key; dbx "old" measured at this start.
func rootFixture(t *testing.T) (diskSeal, *fakeRoot) {
	s, _ := sealFixture(t, 1, "db-list")
	dir := t.TempDir()
	s.locks = rootLocks{key: filepath.Join(dir, "keys", "osixia-atoll-root.key"), log: filepath.Join(dir, "log"), pcr7: filepath.Join(dir, "pcr7")}
	os.MkdirAll(filepath.Dir(s.locks.key), 0o700)
	os.WriteFile(s.locks.key, []byte("root key"), 0o400)
	setStart(t, s, []byte("old"))
	_, running, err := s.runningPolicyKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRoot{slots: map[int]rootSlot{3: {key: string(running)}, 5: {file: "root key"}}, next: map[int]string{}}
	s.run = f.run
	return s, f
}

// setStart is a start with dbx: its log, its PCR 7, dbx in the firmware.
func setStart(t *testing.T, s diskSeal, dbx []byte) []byte {
	events, pcr := measuredLog(dbx)
	os.WriteFile(s.locks.log, events, 0o644)
	os.WriteFile(s.locks.pcr7, []byte(strings.ToUpper(hex.EncodeToString(pcr))+"\n"), 0o644)
	writeDBX(s, dbx)
	return pcr
}

func writeDBX(s diskSeal, dbx []byte) error {
	return os.WriteFile(filepath.Join(s.efivars, "dbx-"+efiImageDB), append([]byte{0x27, 0, 0, 0}, dbx...), 0o644)
}

// The key of root is enrolled on the renewed volume key by the lock bound
// to PCR 7 alone, before root is bound to the signed UKI and that lock
// wiped; a key file left from before, which opens nothing, is drawn
// again; a power cut before each step leaves a lock and ends at the next
// start.
func TestRootKeyAtTheFirstStart(t *testing.T) {
	for _, cut := range []string{"", "cryptsetup luksAddKey", "systemd-cryptenroll --unlock-tpm2-device=auto", "systemd-cryptenroll --wipe-slot"} {
		s, _ := sealFixture(t, 1, "db-list")
		s.locks = rootLocks{key: filepath.Join(t.TempDir(), "keys", "osixia-atoll-root.key")}
		os.MkdirAll(filepath.Dir(s.locks.key), 0o700)
		os.WriteFile(s.locks.key, []byte("read before the renewal"), 0o400)
		f := &fakeRoot{slots: map[int]rootSlot{2: {bare: true}}, next: map[int]string{}, cut: cut}
		s.run = f.run
		for start := 0; start < 2; start++ {
			s.seal(context.Background(), "root", "/dev/vda2", true, "")
			if len(f.slots) == 0 {
				t.Fatalf("%s: no lock", cut)
			}
			f.cut = ""
		}
		key := readKey(s.locks.key)
		if len(key) != 32 || !f.opens(key) || f.hasBare() || len(f.signed()) != 1 || len(f.slots) != 2 {
			t.Fatalf("%s: %+v %q", cut, f.slots, f.ran)
		}
		if fi, _ := os.Stat(s.locks.key); fi.Mode().Perm() != 0o400 {
			t.Fatalf("%s: %v", cut, fi.Mode())
		}
		if _, err := os.Stat(s.locks.key + ".new"); !os.IsNotExist(err) {
			t.Fatalf("%s: new key file left", cut)
		}
	}
}

// A change of dbx: root bound beforehand by its key to the PCR 7 of the
// next start, then dbx written; at the start with it, the old lock goes.
func TestUpdateDBX(t *testing.T) {
	s, f := rootFixture(t)
	_, want := measuredLog([]byte("new"))
	written := false
	err := updateDBX(context.Background(), s, []byte("new"), func(dbx []byte) error {
		signed := f.signed()
		if len(signed) != 2 || len(f.next) != 1 {
			t.Fatalf("written before the lock: %+v", f.slots)
		}
		written = true
		return writeDBX(s, dbx)
	})
	if err != nil || !written {
		t.Fatal(err)
	}
	var lock rootSlot
	for n, l := range f.signed() {
		if n != 3 {
			lock = l
		}
	}
	if lock.pcr7 != ":sha256="+hex.EncodeToString(want) {
		t.Fatalf("%+v", lock)
	}
	// The next start, with the new dbx.
	setStart(t, s, []byte("new"))
	h, _ := s.header(context.Background(), "/dev/vda2")
	if _, err := s.settleRootLocks(context.Background(), "/dev/vda2", h); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.slots[3]; ok || len(f.signed()) != 1 || len(f.next) != 0 || !f.opens("root key") {
		t.Fatalf("%+v %v", f.slots, f.next)
	}
}

// PCR 7 not foreseen: dbx not written, no lock added.
func TestUpdateDBXRefused(t *testing.T) {
	for name, change := range map[string]func(s diskSeal){
		"log otherwise": func(s diskSeal) { os.WriteFile(s.locks.pcr7, []byte(strings.Repeat("00", 32)), 0o644) },
		"no log":        func(s diskSeal) { os.Remove(s.locks.log) },
		"no key":        func(s diskSeal) { os.Remove(s.locks.key) },
		"another dbx waits": func(s diskSeal) {
			writeDBX(s, []byte("written, not started"))
		},
	} {
		s, f := rootFixture(t)
		change(s)
		err := updateDBX(context.Background(), s, []byte("new"), func([]byte) error {
			t.Fatalf("%s: written", name)
			return nil
		})
		if err == nil || len(f.signed()) != 1 || len(f.next) != 0 {
			t.Fatalf("%s: %v %+v", name, err, f.slots)
		}
	}
}

// The firmware keeps another dbx than written: root bound to that one,
// the lock foreseen for the other wiped after.
func TestUpdateDBXKeptOtherwise(t *testing.T) {
	s, f := rootFixture(t)
	if err := updateDBX(context.Background(), s, []byte("new"), func([]byte) error { return writeDBX(s, []byte("new, merged")) }); err != nil {
		t.Fatal(err)
	}
	_, want := measuredLog([]byte("new, merged"))
	if len(f.signed()) != 2 || len(f.next) != 1 {
		t.Fatalf("%+v %v", f.slots, f.next)
	}
	for n, l := range f.signed() {
		if n != 3 && l.pcr7 != ":sha256="+hex.EncodeToString(want) {
			t.Fatalf("%+v", l)
		}
	}
}

// dbx not written (the write failed, or a power cut before it): the next
// start wipes the lock bound beforehand; a power cut before each step of
// the binding never leaves root without the lock of this PCR 7.
func TestUpdateDBXNotWritten(t *testing.T) {
	for _, cut := range []string{"", "cryptsetup token import", "systemd-cryptenroll --unlock-key-file"} {
		s, f := rootFixture(t)
		f.cut = cut
		updateDBX(context.Background(), s, []byte("new"), func([]byte) error { return errors.New("refused by the firmware") })
		f.cut = ""
		h, _ := s.header(context.Background(), "/dev/vda2")
		if _, err := s.settleRootLocks(context.Background(), "/dev/vda2", h); err != nil {
			t.Fatal(err)
		}
		if _, ok := f.slots[3]; !ok || len(f.next) != 0 {
			t.Fatalf("%s: %+v %v", cut, f.slots, f.next)
		}
	}
}

// testUKI is a PE file with a .pcrpkey section of key, as the settling
// reads it.
func testUKI(t *testing.T, path string, key []byte) {
	data := pemPublicKey(key)
	var b bytes.Buffer
	dos := make([]byte, 64)
	copy(dos, "MZ")
	binary.LittleEndian.PutUint32(dos[60:], 64)
	b.Write(dos)
	b.WriteString("PE\x00\x00")
	binary.Write(&b, binary.LittleEndian, struct {
		Machine, Sections             uint16
		Time, Symbols, NSymbols       uint32
		OptionalSize, Characteristics uint16
	}{0x8664, 1, 0, 0, 0, 0, 0x22})
	at := uint32(b.Len() + 40)
	name := [8]byte{}
	copy(name[:], ".pcrpkey")
	binary.Write(&b, binary.LittleEndian, struct {
		Name                                       [8]byte
		VirtualSize, VirtualAddress, Size, Pointer uint32
		Relocs, Lines                              uint32
		NRelocs, NLines                            uint16
		Characteristics                            uint32
	}{name, uint32(len(data)), 0x1000, uint32(len(data)), at, 0, 0, 0, 0, 0x40000040})
	b.Write(data)
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A new key of the PCR 11 policy: a lock for it added by the key of root;
// under the new key, the old lock kept while a UKI of the EFI partition
// carries the old key, wiped once none does.
func TestPolicyKeyRotation(t *testing.T) {
	s, f := rootFixture(t)
	s.locks.boot = t.TempDir()
	_, old, _ := s.runningPolicyKey()
	block, _ := pem.Decode(testPCRPublic(t))
	key := block.Bytes
	if err := s.bindRootToPolicyKey(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	if len(f.signed()) != 2 {
		t.Fatalf("%+v", f.slots)
	}
	// Again: nothing more.
	s.bindRootToPolicyKey(context.Background(), key)
	if len(f.signed()) != 2 {
		t.Fatalf("%+v", f.slots)
	}
	// A start under the old key, the new UKI staged: both kept.
	testUKI(t, filepath.Join(s.locks.boot, "atoll-b.pending"), key)
	testUKI(t, filepath.Join(s.locks.boot, "atoll-a.efi"), old)
	h, _ := s.header(context.Background(), "/dev/vda2")
	s.settleRootLocks(context.Background(), "/dev/vda2", h)
	if len(f.signed()) != 2 {
		t.Fatalf("%+v", f.slots)
	}
	// Under the new key, the old UKI still there: kept, for going back.
	os.WriteFile(filepath.Join(s.enroll, pcrPublicName), pemPublicKey(key), 0o644)
	h, _ = s.header(context.Background(), "/dev/vda2")
	s.settleRootLocks(context.Background(), "/dev/vda2", h)
	if len(f.signed()) != 2 {
		t.Fatalf("%+v", f.slots)
	}
	// The old UKI gone: its lock goes.
	os.Remove(filepath.Join(s.locks.boot, "atoll-a.efi"))
	h, _ = s.header(context.Background(), "/dev/vda2")
	s.settleRootLocks(context.Background(), "/dev/vda2", h)
	if _, ok := f.slots[3]; ok || len(f.signed()) != 1 {
		t.Fatalf("%+v", f.slots)
	}
}

// A change of dbx waits for a restart: no new key of the policy, and
// none while a key changes.
func TestRotationAndDBXOneAtATime(t *testing.T) {
	s, f := rootFixture(t)
	block, _ := pem.Decode(testPCRPublic(t))
	f.next[20] = string(bootchain.NextJSON(bootchain.NextLock{Slot: 3, PCR7: bootchain.Digest(nil), DBX: bootchain.Digest(nil)}))
	if err := s.bindRootToPolicyKey(context.Background(), block.Bytes); err == nil {
		t.Fatal("bound while dbx waits")
	}
	delete(f.next, 20)
	s.bindRootToPolicyKey(context.Background(), block.Bytes)
	if err := updateDBX(context.Background(), s, []byte("new"), func([]byte) error { return nil }); err == nil {
		t.Fatal("dbx while a key changes")
	}
}
