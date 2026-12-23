package diskerase

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"

	"github.com/osixia/atoll/agent/internal/tpmclear"
	"github.com/osixia/atoll/agent/internal/tpmcounter"
	"github.com/osixia/atoll/agent/internal/tpmseal"
	"github.com/osixia/atoll/agent/internal/vmtest"
)

const mib = 1 << 20

// gpt writes a primary GPT of parts: type, name, first MiB and MiBs.
type gptPart struct {
	kind, name  string
	start, size int64
	luks        bool
}

func gpt(disk []byte, id byte, parts []gptPart) {
	entries := make([]byte, 128*128)
	for i, p := range parts {
		e := entries[i*128:]
		kind, _ := hex.DecodeString(p.kind)
		copy(e, kind)
		for j := range 16 {
			e[16+j] = byte(i + 1)
		}
		binary.LittleEndian.PutUint64(e[32:], uint64(p.start*mib/512))
		binary.LittleEndian.PutUint64(e[40:], uint64((p.start+p.size)*mib/512-1))
		for j, c := range utf16.Encode([]rune(p.name)) {
			binary.LittleEndian.PutUint16(e[56+2*j:], c)
		}
		if p.luks {
			copy(disk[p.start*mib:], "LUKS\xba\xbe")
		}
	}
	h := disk[512:1024]
	copy(h, "EFI PART")
	binary.LittleEndian.PutUint32(h[12:], 92)
	h[56] = id
	binary.LittleEndian.PutUint64(h[72:], 2)
	binary.LittleEndian.PutUint32(h[80:], 128)
	binary.LittleEndian.PutUint32(h[84:], 128)
	binary.LittleEndian.PutUint32(h[88:], crc32.ChecksumIEEE(entries))
	binary.LittleEndian.PutUint32(h[16:], 0)
	binary.LittleEndian.PutUint32(h[16:], crc32.ChecksumIEEE(h[:92]))
	copy(disk[1024:], entries)
}

const linuxType = "af3dc60f838472478e793d69d8477de4"

func atollParts(luks bool) []gptPart {
	return []gptPart{{espType, "esp", 1, 4, false}, {linuxType, "root", 5, 10, luks}, {linuxType, swapName, 15, 3, false}, {linuxType, "data", 18, 12, luks}}
}

// host makes a computer in a directory: its disk vda and, encrypted, the
// volumes over it.
func host(t *testing.T, disk []byte, luks bool) (System, string) {
	t.Helper()
	dir := t.TempDir()
	s := System{Sys: filepath.Join(dir, "sys"), Dev: filepath.Join(dir, "dev"), Mountinfo: filepath.Join(dir, "mountinfo")}
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(to, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, path); err != nil {
			t.Fatal(err)
		}
	}
	addDisk := func(name string, content []byte) string {
		d := filepath.Join(s.Sys, "devices", name)
		write(filepath.Join(d, "size"), strconv.Itoa(int(len(content)/512)))
		write(filepath.Join(d, "queue/logical_block_size"), "512\n")
		link(d, filepath.Join(s.Sys, "class/block", name))
		link(d, filepath.Join(s.Sys, "block", name))
		write(filepath.Join(s.Dev, name), string(content))
		return d
	}
	d := addDisk("vda", disk)
	for name, start := range map[string]int64{"vda2": 5, "vda4": 18} {
		write(filepath.Join(d, name, "partition"), name[3:])
		write(filepath.Join(d, name, "start"), strconv.Itoa(int(start*mib/512)))
		link(filepath.Join(d, name), filepath.Join(s.Sys, "class/block", name))
	}
	numbers := map[string]string{"vda2": "254:2", "vda4": "254:4"}
	if luks {
		// Data authenticated too, over dm-integrity.
		for name, under := range map[string]string{"dm-0": "vda2", "dm-1": "dm-2", "dm-2": "vda4"} {
			m := filepath.Join(s.Sys, "devices", name)
			uuid := "CRYPT-LUKS2-x"
			if name == "dm-2" {
				uuid = "CRYPT-SUBDEV-x"
			}
			write(filepath.Join(m, "dm/uuid"), uuid)
			to := filepath.Join(d, under)
			if strings.HasPrefix(under, "dm") {
				to = filepath.Join(s.Sys, "devices", under)
			}
			link(to, filepath.Join(m, "slaves", under))
		}
		numbers = map[string]string{"dm-0": "254:2", "dm-1": "254:4"}
	}
	for name, number := range numbers {
		to := filepath.Join(d, name)
		if luks {
			to = filepath.Join(s.Sys, "devices", name)
		}
		link(to, filepath.Join(s.Sys, "dev/block", number))
	}
	write(s.Mountinfo, "1 0 0:30 / / rw - overlay x rw\n2 1 254:2 / /sysroot ro - ext4 x rw\n3 1 254:4 / /var/lib/osixia-atoll rw - ext4 x rw\n")
	return s, dir
}

// memory is a disk in memory that can refuse and lie.
type memory struct {
	b       []byte
	refuse  func(off, size int64) bool
	lie     bool
	syncErr error
	stopAt  int64 // panics, a power cut, past that many bytes written
	written int64
	order   []int64
}

func (m *memory) ReadAt(b []byte, off int64) (int, error) { return copy(b, m.b[off:]), nil }
func (m *memory) WriteAt(b []byte, off int64) (int, error) {
	if m.refuse != nil && m.refuse(off, int64(len(b))) {
		return 0, errors.New("input/output error")
	}
	m.order = append(m.order, off)
	if m.written += int64(len(b)); m.stopAt > 0 && m.written > m.stopAt {
		panic("cut")
	}
	if m.lie {
		return len(b), nil
	}
	return copy(m.b[off:], b), nil
}
func (m *memory) Discard(int64, int64) error      { return errors.New("not supported") }
func (m *memory) Sync() error                     { return m.syncErr }
func (m *memory) Buffer(size int) ([]byte, error) { return make([]byte, size), nil }

func filled(parts []gptPart) []byte {
	disk := bytes.Repeat([]byte("secret! "), 32*mib/8)
	gpt(disk, 7, parts)
	return disk
}

func plan(t *testing.T, luks bool) (System, Plan, []byte) {
	t.Helper()
	disk := filled(atollParts(luks))
	s, _ := host(t, disk, luks)
	p, err := s.Plan()
	if err != nil {
		t.Fatal(err)
	}
	return s, p, disk
}

func TestPlan(t *testing.T) {
	for _, luks := range []bool{false, true} {
		s, p, _ := plan(t, luks)
		if p.Long() == luks {
			t.Errorf("encrypted %v: long %v", luks, p.Long())
		}
		if encrypted, err := s.Encrypted(); err != nil || encrypted != luks {
			t.Errorf("encrypted %v: %v, %v", luks, encrypted, err)
		}
		var roles []Role
		for _, q := range p.Parts {
			roles = append(roles, q.Role)
		}
		if !slices.Equal(roles, []Role{RoleESP, RoleRoot, RoleSwap, RoleData}) {
			t.Errorf("roles %v", roles)
		}
		b, err := p.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if q, err := Decode(b); err != nil || q.Disk != p.Disk || !slices.Equal(q.Parts, p.Parts) {
			t.Errorf("decoded %+v, %v", q, err)
		}
		if _, err := Decode(append(b, '{')); err == nil {
			t.Error("more after the plan taken")
		}
	}
}

func TestPlanRefused(t *testing.T) {
	// Mounted encrypted, but no LUKS header where it should be.
	s, _ := host(t, filled(atollParts(false)), true)
	if _, err := s.Plan(); err == nil {
		t.Error("a volume without header planned as its keys only")
	}
	// A damaged table.
	disk := filled(atollParts(false))
	disk[1024+20]++
	s, _ = host(t, disk, false)
	if _, err := s.Plan(); err == nil {
		t.Error("a damaged table taken")
	}
	// Data elsewhere.
	s, _ = host(t, filled(atollParts(false)), false)
	if err := os.WriteFile(s.Mountinfo, []byte("2 1 254:2 / /sysroot ro - ext4 x rw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Plan(); err == nil {
		t.Error("planned without data")
	}
}

func TestFind(t *testing.T) {
	s, p, disk := plan(t, true)
	if path, err := s.Find(p); err != nil || path != filepath.Join(s.Dev, "vda") {
		t.Fatalf("%q, %v", path, err)
	}
	add := func(name string, content []byte) {
		d := filepath.Join(s.Sys, "devices", name)
		for path, value := range map[string]string{"size": strconv.Itoa(int(len(content) / 512)), "queue/logical_block_size": "512"} {
			_ = os.MkdirAll(filepath.Dir(filepath.Join(d, path)), 0o755)
			_ = os.WriteFile(filepath.Join(d, path), []byte(value), 0o600)
		}
		_ = os.Symlink(d, filepath.Join(s.Sys, "class/block", name))
		_ = os.Symlink(d, filepath.Join(s.Sys, "block", name))
		_ = os.WriteFile(filepath.Join(s.Dev, name), content, 0o600)
	}
	// A copy of the disk plugged in: the one in its place is taken.
	add("sda", disk)
	if path, err := s.Find(p); err != nil || path != filepath.Join(s.Dev, "vda") {
		t.Fatalf("with a copy: %q, %v", path, err)
	}
	// Its place changed: two alike, none taken.
	moved := p
	moved.Path = "/sys/elsewhere"
	if path, err := s.Find(moved); err == nil {
		t.Fatalf("one of two alike taken: %q", path)
	}
	other := p
	other.Disk = strings.Repeat("0", 32)
	if path, err := s.Find(other); err == nil {
		t.Fatalf("another disk taken: %q", path)
	}
}

func TestRunLong(t *testing.T) {
	_, p, disk := plan(t, false)
	m := &memory{b: disk}
	chips, last := 0, int64(0)
	err := Run(p, m, func() {
		chips++
		// Data gone, root still there to start again on.
		if bytes.Contains(m.b[18*mib:30*mib], []byte("secret")) || !bytes.Contains(m.b[5*mib:15*mib], []byte("secret")) {
			t.Error("the TPM cleared out of its turn")
		}
	}, func(done, total int64) {
		if done < last || total != int64(len(disk)) {
			t.Errorf("progress %d of %d", done, total)
		}
		last = done
	})
	if err != nil || chips != 1 || last != int64(len(disk)) {
		t.Fatalf("%v, chip %d, done %d", err, chips, last)
	}
	if !bytes.Equal(m.b, make([]byte, len(m.b))) {
		t.Fatal("something left on the disk")
	}
}

func TestRunKeys(t *testing.T) {
	_, p, disk := plan(t, true)
	before := bytes.Clone(disk)
	m := &memory{b: disk}
	if err := Run(p, m, func() {}, func(int64, int64) {}); err != nil {
		t.Fatal(err)
	}
	// Smaller here than a header: overwritten whole.
	for _, q := range p.Parts {
		if bytes.Contains(m.b[q.Offset:q.Offset+q.Size], []byte("secret")) {
			t.Errorf("%s left", q.Role)
		}
	}
	if bytes.Equal(before[:mib], m.b[:mib]) || bytes.Contains(m.b[:mib], []byte("EFI PART")) {
		t.Error("the table left")
	}
	if m.order[0] != 18*mib {
		t.Errorf("data not first: %d", m.order[0])
	}
}

// On a large volume, only its header is written.
func TestRunHeaderOnly(t *testing.T) {
	const size = 400 * mib
	q := func(id string, role Role, at, n int64, keys bool) Part {
		return Part{ID: strings.Repeat(id, 32), Role: role, Offset: at * mib, Size: n * mib, Keys: keys}
	}
	p := Plan{Version: planVersion, Disk: strings.Repeat("a", 32), Size: size, Parts: []Part{q("1", RoleRoot, 0, 10, true), q("2", RoleData, 10, 390, true)}}
	m := &memory{b: make([]byte, size)}
	for i := range m.b {
		m.b[i] = 1
	}
	if err := Run(p, m, func() {}, func(int64, int64) {}); err != nil {
		t.Fatal(err)
	}
	if m.written != 170*mib || m.b[170*mib] != 1 {
		t.Errorf("%d MiB written", m.written/mib)
	}
}

// Cut anywhere, the plan is taken up from its start and ends.
func TestRunCut(t *testing.T) {
	for _, luks := range []bool{false, true} {
		_, p, disk := plan(t, luks)
		m := &memory{b: disk, stopAt: 14 * mib}
		func() {
			defer func() {
				if recover() == nil {
					t.Error("not cut")
				}
			}()
			_ = Run(p, m, func() {}, func(int64, int64) {})
		}()
		if !bytes.Contains(m.b[512:1024], []byte("EFI PART")) {
			t.Fatal("the table gone before the end")
		}
		m.stopAt = 0
		if err := Run(p, m, func() {}, func(int64, int64) {}); err != nil || bytes.Contains(m.b, []byte("secret")) {
			t.Fatalf("not ended after a cut: %v", err)
		}
	}
}

func TestRunFailures(t *testing.T) {
	for name, m := range map[string]*memory{
		"a bad block":      {refuse: func(off, size int64) bool { return off <= 20*mib && off+size > 20*mib }},
		"a dead disk":      {refuse: func(int64, int64) bool { return true }},
		"a disk that lies": {lie: true},
		"not kept":         {syncErr: errors.New("input/output error")},
	} {
		_, p, disk := plan(t, false)
		m.b = disk
		chips := 0
		if err := Run(p, m, func() { chips++ }, func(int64, int64) {}); !errors.Is(err, ErrNotErased) || chips != 1 {
			t.Errorf("%s: %v, chip %d", name, err, chips)
		}
		if name == "a bad block" && bytes.Count(m.b, []byte("secret! ")) != block/8 {
			t.Error("more left than the bad block")
		}
	}
}

func TestClearTPM(t *testing.T) {
	path := vmtest.SWTPM(t)
	chip := func() tpmseal.TPM { return tpmseal.AtSocket(path) }
	fill := func() {
		t.Helper()
		if err := chip().DefineIndex(LockoutIndexes[0], make([]byte, 32), []byte("x"), make([]byte, tpmseal.IndexSize)); err != nil {
			t.Fatal(err)
		}
	}
	with := func(f func(c transport.TPM)) {
		t.Helper()
		c, err := linuxudstpm.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		f(c)
	}
	left := func(c transport.TPM, index uint32) bool {
		_, err := tpm2.NVReadPublic{NVIndex: tpm2.TPMHandle(index)}.Execute(c)
		return err == nil
	}
	fill()
	with(func(c transport.TPM) {
		if cleared, err := ClearTPM(c); err != nil || !cleared || left(c, LockoutIndexes[0]) {
			t.Fatalf("cleared %v, %v", cleared, err)
		}
	})
	fill()
	with(func(c transport.TPM) {
		if err := tpmclear.Forbid(c); err != nil {
			t.Fatal(err)
		}
		if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex: tpmcounter.Index, NameAlg: tpm2.TPMAlgSHA256, DataSize: 8,
			Attributes: tpm2.TPMANV{AuthRead: true, AuthWrite: true, NT: tpm2.TPMNTCounter, NoDA: true},
		})}).Execute(c); err != nil {
			t.Fatal(err)
		}
		if cleared, err := ClearTPM(c); err != nil || cleared {
			t.Fatalf("forbidden: cleared %v, %v", cleared, err)
		}
		for _, index := range indexes {
			if left(c, index) {
				t.Errorf("index %#x left", index)
			}
		}
	})
}
