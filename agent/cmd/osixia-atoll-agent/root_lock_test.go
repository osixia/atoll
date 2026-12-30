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
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/osixia/atoll/agent/internal/bootchain"
)

// fakeRoot is the LUKS2 header of root: its key slots, each a TPM lock,
// provisional or of the signed policy (its PCR 7 value and public key),
// sealed under a storage key of the TPM, or a key file's content; and its
// tokens of ours.
type fakeRoot struct {
	slots  map[int]rootSlot
	tokens map[int]string // token id: its JSON
	// srk: the storage key of the TPM now, "tpm" without.
	srk func() string
	cut string
	ran []string
}

type rootSlot struct {
	provisional bool
	dead        bool   // marked so: its policy is no longer that of a new one
	pcr7, key   string // a lock of the signed policy
	srk         string // the storage key of the TPM a lock was sealed under
	file        string // a key file's content
}

func newFakeRoot(slots map[int]rootSlot) *fakeRoot {
	return &fakeRoot{slots: slots, tokens: map[int]string{}}
}

func (f *fakeRoot) storageKey() string {
	if f.srk == nil {
		return "tpm"
	}
	return f.srk()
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
		case s.provisional:
			tokens[fmt.Sprint(10+n)] = map[string]any{"type": "systemd-tpm2", "keyslots": []string{fmt.Sprint(n)}, "tpm2-pcrs": []int{}, "tpm2-policy-hash": strings.Repeat("0", 64)}
		case s.key != "":
			tokens[fmt.Sprint(10+n)] = map[string]any{"type": "systemd-tpm2", "keyslots": []string{fmt.Sprint(n)}, "tpm2-pcrs": []int{7},
				"tpm2_pubkey_pcrs": []int{11}, "tpm2_pubkey": base64.StdEncoding.EncodeToString([]byte(s.key))}
		}
	}
	for id, j := range f.tokens {
		tokens[fmt.Sprint(id)] = json.RawMessage(j)
	}
	b, _ := json.Marshal(map[string]any{"tokens": tokens, "keyslots": keyslots})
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
		// As cryptsetup: the token of the TPM answers before the key file.
		if s, ok := f.slots[slot]; ok && s.file == "" && !slices.Contains(args, "--disable-external-tokens") {
			return nil, nil
		}
		if s, ok := f.slots[slot]; ok && s.file != "" && s.file == readKey(flagValue(args, "--key-file")) {
			return nil, nil
		}
		return nil, errors.New("no key")
	case name == "cryptsetup" && args[0] == "token" && args[1] == "import" && slices.Contains(args, "--token-replace"):
		var id int
		fmt.Sscanf(args[3], "%d", &id)
		slot := f.slots[id-10]
		slot.dead = !strings.Contains(string(stdin), strings.Repeat("0", 64))
		f.slots[id-10] = slot
	case name == "cryptsetup" && args[0] == "token" && args[1] == "import":
		f.tokens[f.freeToken()] = string(stdin)
	case name == "cryptsetup" && args[0] == "token" && args[1] == "remove":
		var id int
		fmt.Sscanf(args[3], "%d", &id)
		delete(f.tokens, id)
	case name == "systemd-cryptenroll" && strings.HasPrefix(args[0], "--wipe-slot="):
		var slot int
		fmt.Sscanf(args[0], "--wipe-slot=%d", &slot)
		delete(f.slots, slot)
	case name == "systemd-cryptenroll":
		// The system in its course opens no TPM lock: the key of root
		// alone adds one.
		file := flagValue(args, "--unlock-key-file")
		if file == "" || !f.opens(readKey(file)) {
			return nil, errors.New("key file opens nothing")
		}
		pcrs := flagValue(args, "--tpm2-pcrs")
		if public := flagValue(args, "--tpm2-public-key"); public != "" {
			b, _ := os.ReadFile(public)
			block, _ := pem.Decode(b)
			lock := rootSlot{pcr7: strings.TrimPrefix(pcrs, "7"), key: string(block.Bytes), srk: f.storageKey()}
			for _, slot := range f.slots {
				if slot.pcr7 == lock.pcr7 && slot.key == lock.key {
					return nil, nil // "already enrolled, executing no operation"
				}
			}
			f.slots[f.free()] = lock
		} else if pcrs == "" && !slices.Contains(args, "--tpm2-public-key=") {
			// The public key systemd-stub left in /run/systemd, taken by
			// default: neither a provisional lock nor a signed one.
			f.slots[f.free()] = rootSlot{key: "default", srk: f.storageKey()}
		} else if pcrs == "" {
			for _, slot := range f.slots {
				if slot.provisional && !slot.dead {
					return nil, nil // "already enrolled, executing no operation"
				}
			}
			f.slots[f.free()] = rootSlot{provisional: true, srk: f.storageKey()}
		} else {
			return nil, errors.New("unexpected lock")
		}
	}
	return nil, nil
}

func (f *fakeRoot) freeToken() int {
	for n := 20; ; n++ {
		if _, ok := f.tokens[n]; !ok {
			return n
		}
	}
}

// typed are the tokens of type kind.
func (f *fakeRoot) typed(kind string) map[int]string {
	out := map[int]string{}
	for id, j := range f.tokens {
		if strings.Contains(j, `"type":"`+kind+`"`) {
			out[id] = j
		}
	}
	return out
}

func (f *fakeRoot) opens(key string) bool {
	for _, s := range f.slots {
		if s.file != "" && s.file == key {
			return true
		}
	}
	return false
}

// tpmOpens tells whether a TPM lock of slots opens with the storage key
// of the TPM now: root opens at the next start.
func (f *fakeRoot) tpmOpens(slots map[int]rootSlot) bool {
	for _, s := range slots {
		if (s.provisional || s.key != "") && s.srk == f.storageKey() {
			return true
		}
	}
	return false
}

// provisional are the key slots of the provisional locks.
func (f *fakeRoot) provisional() []int {
	var out []int
	for n, s := range f.slots {
		if s.provisional {
			out = append(out, n)
		}
	}
	return out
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
	return measuredLogOf([]byte("db-list"), dbx, nil)
}

func measuredLogOf(db, dbx []byte, authorities [][]byte) ([]byte, []byte) {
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
	add := func(kind uint32, data []byte) {
		sum := sha256.Sum256(data)
		w(uint32(7))
		w(kind)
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
	add(0x80000001, variable(imageDB, "db", db))
	add(0x80000001, variable(imageDB, "dbx", dbx))
	add(4, []byte{0, 0, 0, 0})
	for _, a := range authorities {
		add(0x800000e0, variable(imageDB, "db", a))
	}
	return b.Bytes(), pcr[:]
}

// rootFixture: root bound to the signed UKI under the key of the tree,
// with its key; dbx "old" measured at this start.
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
	f := newFakeRoot(map[int]rootSlot{3: {key: string(running), srk: "tpm"}, 5: {file: "root key"}})
	s.run, s.tpm = f.run, nil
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

// updateDBX is a change of dbx alone.
func updateDBX(ctx context.Context, s diskSeal, dbx []byte, write func([]byte) error) error {
	return s.changeStart(ctx, "dbx", func(m *bootchain.Measured) { m.DBX = dbx }, func() error { return write(dbx) })
}

func writeDBX(s diskSeal, dbx []byte) error {
	return os.WriteFile(filepath.Join(s.efivars, "dbx-"+efiImageDB), append([]byte{0x27, 0, 0, 0}, dbx...), 0o644)
}

// The key of root opens its own slot alone, the token of the TPM, which
// answers for the other one, not taken for it; another key opens none.
func TestKeySlotNotByToken(t *testing.T) {
	s, _ := rootFixture(t)
	if slot, err := s.keySlot(context.Background(), "/dev/root", s.locks.key); err != nil || slot != 5 {
		t.Fatalf("slot %d: %v", slot, err)
	}
	other := filepath.Join(t.TempDir(), "other.key")
	os.WriteFile(other, []byte("another key"), 0o400)
	if slot, err := s.keySlot(context.Background(), "/dev/root", other); err == nil {
		t.Fatalf("another key taken, slot %d", slot)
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
		if len(signed) != 2 || len(f.typed(bootchain.NextToken)) != 1 {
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
	if _, ok := f.slots[3]; ok || len(f.signed()) != 1 || len(f.typed(bootchain.NextToken)) != 0 || !f.opens("root key") {
		t.Fatalf("%+v %v", f.slots, f.typed(bootchain.NextToken))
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
		if err == nil || len(f.signed()) != 1 || len(f.typed(bootchain.NextToken)) != 0 {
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
	if len(f.signed()) != 2 || len(f.typed(bootchain.NextToken)) != 1 {
		t.Fatalf("%+v %v", f.slots, f.typed(bootchain.NextToken))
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
		if _, ok := f.slots[3]; !ok || len(f.typed(bootchain.NextToken)) != 0 {
			t.Fatalf("%s: %+v %v", cut, f.slots, f.typed(bootchain.NextToken))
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
	if err := s.bindRootToImage(context.Background(), key, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.signed()) != 2 {
		t.Fatalf("%+v", f.slots)
	}
	// Again: nothing more.
	s.bindRootToImage(context.Background(), key, nil, nil)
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
	f.tokens[20] = string(bootchain.NextJSON(bootchain.NextLock{Slot: 3, PCR7: bootchain.Digest(nil), DB: bootchain.Digest(nil), DBX: bootchain.Digest(nil)}))
	if err := s.bindRootToImage(context.Background(), block.Bytes, nil, nil); err == nil {
		t.Fatal("bound while dbx waits")
	}
	delete(f.tokens, 20)
	s.bindRootToImage(context.Background(), block.Bytes, nil, nil)
	if err := updateDBX(context.Background(), s, []byte("new"), func([]byte) error { return nil }); err == nil {
		t.Fatal("dbx while a key changes")
	}
}
