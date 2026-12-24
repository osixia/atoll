// Package diskerase erases the disk of this computer for good, on our ISO
// (ARCHITECTURE.md 6.0, « Effacer cet ordinateur »): the plan made and kept
// in root while the system runs, then the erasing itself, once nothing uses
// the disk any more (osixia-atoll-erase).
package diskerase

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Role is what a partition is for: it decides the order.
type Role string

const (
	RoleData  Role = "data"
	RoleSwap  Role = "swap"
	RoleRoot  Role = "root"
	RoleESP   Role = "esp"
	RoleOther Role = "other"
)

// swapName is the name the installer gives the partition of the swap,
// encrypted by a key drawn at each start and never kept.
const swapName = "osixia-atoll-swap"

// Part is a partition of the disk.
type Part struct {
	ID     string `json:"id"` // its GPT identifier, in hexadecimal
	Role   Role   `json:"role"`
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
	// Keys: a LUKS volume; destroying its header, which holds its keys, is
	// enough.
	Keys bool `json:"keys,omitempty"`
}

// Plan is what is erased. It says of each partition whether it was
// encrypted when the erasing was asked: taken up after a cut, a header
// destroyed already no longer tells.
type Plan struct {
	Version int    `json:"version"`
	Disk    string `json:"disk"` // GPT identifier of the disk, in hexadecimal
	Path    string `json:"path"` // its place in /sys, between two disks alike
	Size    int64  `json:"size"`
	Parts   []Part `json:"parts"`
}

const planVersion = 1

// PlanPath is where the plan is kept: in the /var of root, common to its two
// versions of the system, never on data; root alone writes there. Once it is
// there, whatever happens, the computer is erased.
const PlanPath = "/var/lib/osixia-atoll-erase/plan.json"

// Long tells whether the whole disk has to be written over, root or data
// not being encrypted.
func (p Plan) Long() bool {
	return slices.ContainsFunc(p.Parts, func(q Part) bool {
		return !q.Keys && q.Role != RoleESP && q.Role != RoleSwap
	})
}

func byOffset(a, b Part) int { return cmp.Compare(a.Offset, b.Offset) }

func (p Plan) check() error {
	if p.Version != planVersion || len(p.Disk) != 32 || p.Size <= 0 || len(p.Parts) == 0 {
		return errors.New("invalid erase plan")
	}
	roles := map[Role]int{}
	end := int64(0)
	for _, q := range slices.SortedFunc(slices.Values(p.Parts), byOffset) {
		if len(q.ID) != 32 || q.Offset < end || q.Size <= 0 || q.Size > p.Size-q.Offset {
			return errors.New("invalid partition in the erase plan")
		}
		end = q.Offset + q.Size
		roles[q.Role]++
	}
	if roles[RoleRoot] != 1 || roles[RoleData] != 1 {
		return errors.New("erase plan without root or data")
	}
	return nil
}

// Encode gives the plan as it is kept, Decode reads it again.
func (p Plan) Encode() ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	return json.Marshal(p)
}

func Decode(b []byte) (Plan, error) {
	var p Plan
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return Plan{}, err
	}
	if _, err := d.Token(); err != io.EOF {
		return Plan{}, errors.New("more after the erase plan")
	}
	return p, p.check()
}

// System is where the disks are read: "/sys", "/dev" and the mountinfo of
// the system in its course.
type System struct{ Sys, Dev, Mountinfo string }

// Host is this computer.
var Host = System{Sys: "/sys", Dev: "/dev", Mountinfo: "/proc/self/mountinfo"}

// Where root and data are mounted: under OSTree, root itself is at
// /sysroot, / being its verified tree.
const (
	rootMount = "/sysroot"
	dataMount = "/var/lib/osixia-atoll"
)

type volume struct {
	disk, part string // names of the kernel
	encrypted  bool
}

// volume finds the partition under the file system mounted at target.
func (s System) volume(target string) (volume, error) {
	b, err := os.ReadFile(s.Mountinfo)
	if err != nil {
		return volume{}, err
	}
	number := ""
	for line := range strings.Lines(string(b)) {
		// The last mount at a place is the one seen.
		if f := strings.Fields(line); len(f) > 4 && f[4] == target {
			number = f[2]
		}
	}
	if number == "" {
		return volume{}, fmt.Errorf("%s not mounted", target)
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(s.Sys, "dev/block", number))
	if err != nil {
		return volume{}, err
	}
	var v volume
	// dm-crypt, over dm-integrity when the disk is authenticated.
	for range 8 {
		if _, err := os.Stat(filepath.Join(dir, "partition")); err == nil {
			v.part, v.disk = filepath.Base(dir), filepath.Base(filepath.Dir(dir))
			return v, nil
		}
		if uuid, err := os.ReadFile(filepath.Join(dir, "dm/uuid")); err == nil && strings.HasPrefix(string(uuid), "CRYPT-LUKS") {
			v.encrypted = true
		}
		under, err := os.ReadDir(filepath.Join(dir, "slaves"))
		if err != nil || len(under) != 1 {
			return volume{}, fmt.Errorf("%s: not on one partition", target)
		}
		if dir, err = filepath.EvalSymlinks(filepath.Join(dir, "slaves", under[0].Name())); err != nil {
			return volume{}, err
		}
	}
	return volume{}, fmt.Errorf("%s: not on a partition", target)
}

// Encrypted tells whether root and data are both encrypted: erasing then
// takes seconds.
func (s System) Encrypted() (bool, error) {
	root, err := s.volume(rootMount)
	if err != nil {
		return false, err
	}
	data, err := s.volume(dataMount)
	return root.encrypted && data.encrypted, err
}

// Plan makes the plan of the disk of root, refused at the least doubt.
func (s System) Plan() (Plan, error) {
	root, err := s.volume(rootMount)
	if err != nil {
		return Plan{}, err
	}
	data, err := s.volume(dataMount)
	if err != nil {
		return Plan{}, err
	}
	if root.disk != data.disk || root.part == data.part {
		return Plan{}, errors.New("root and data not on two partitions of one disk")
	}
	f, err := os.Open(filepath.Join(s.Dev, root.disk))
	if err != nil {
		return Plan{}, err
	}
	defer f.Close()
	size, sector, err := s.geometry(root.disk)
	if err != nil {
		return Plan{}, err
	}
	t, err := readTable(f, size, sector)
	if err != nil {
		return Plan{}, err
	}
	path, err := filepath.EvalSymlinks(filepath.Join(s.Sys, "class/block", root.disk))
	if err != nil {
		return Plan{}, err
	}
	p := Plan{Version: planVersion, Disk: t.id, Path: path, Size: size}
	for _, e := range t.entries {
		q := Part{ID: e.id, Role: RoleOther, Offset: e.offset, Size: e.size}
		magic := make([]byte, 6)
		if _, err := f.ReadAt(magic, e.offset); err != nil {
			return Plan{}, err
		}
		q.Keys = string(magic) == "LUKS\xba\xbe"
		var mounted *volume
		switch {
		case s.starts(root, e.offset):
			q.Role, mounted = RoleRoot, &root
		case s.starts(data, e.offset):
			q.Role, mounted = RoleData, &data
		case e.kind == espType:
			q.Role = RoleESP
		case e.name == swapName:
			q.Role = RoleSwap
		}
		if mounted != nil && mounted.encrypted != q.Keys {
			return Plan{}, fmt.Errorf("partition %s: encryption not as mounted", mounted.part)
		}
		p.Parts = append(p.Parts, q)
	}
	return p, p.check()
}

// starts tells whether the partition of v is the one at offset.
func (s System) starts(v volume, offset int64) bool {
	n, err := readInt(filepath.Join(s.Sys, "class/block", v.part, "start"))
	return err == nil && n*512 == offset
}

// geometry gives the size of a disk and of its sectors, in bytes.
func (s System) geometry(disk string) (size, sector int64, err error) {
	dir := filepath.Join(s.Sys, "class/block", disk)
	if size, err = readInt(filepath.Join(dir, "size")); err != nil {
		return 0, 0, err
	}
	if sector, err = readInt(filepath.Join(dir, "queue/logical_block_size")); err != nil {
		return 0, 0, err
	}
	if size <= 0 || sector != 512 && sector != 4096 {
		return 0, 0, fmt.Errorf("disk %s: unexpected size", disk)
	}
	return size * 512, sector, nil
}

func readInt(path string) (int64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
}

// Find gives the device of the disk of the plan, its table the one planned:
// never another disk, and of two alike (a copy plugged in) the one in the
// place of the plan.
func (s System) Find(p Plan) (string, error) {
	disks, err := os.ReadDir(filepath.Join(s.Sys, "block"))
	if err != nil {
		return "", err
	}
	var found []string
	for _, d := range disks {
		size, sector, err := s.geometry(d.Name())
		if err != nil || size != p.Size {
			continue
		}
		f, err := os.Open(filepath.Join(s.Dev, d.Name()))
		if err != nil {
			continue
		}
		t, err := readTable(f, size, sector)
		f.Close()
		if err != nil || !t.matches(p) {
			continue
		}
		if path, err := filepath.EvalSymlinks(filepath.Join(s.Sys, "block", d.Name())); err == nil && path == p.Path {
			return filepath.Join(s.Dev, d.Name()), nil
		}
		found = append(found, filepath.Join(s.Dev, d.Name()))
	}
	if len(found) != 1 {
		return "", fmt.Errorf("%d disks like the one to erase", len(found))
	}
	return found[0], nil
}

// table is a GPT.
type table struct {
	id      string
	entries []entry
}

type entry struct {
	id, kind, name string
	offset, size   int64
}

// espType is the type of an EFI partition, as the table writes it.
const espType = "28732ac11ff8d211ba4b00a0c93ec93b"

func (t table) matches(p Plan) bool {
	if t.id != p.Disk || len(t.entries) != len(p.Parts) {
		return false
	}
	for i, e := range t.entries {
		if q := p.Parts[i]; e.id != q.ID || e.offset != q.Offset || e.size != q.Size {
			return false
		}
	}
	return true
}

// readTable reads the primary GPT of a disk, its checksums verified.
func readTable(r io.ReaderAt, size, sector int64) (table, error) {
	h := make([]byte, sector)
	if _, err := r.ReadAt(h, sector); err != nil {
		return table{}, err
	}
	length := binary.LittleEndian.Uint32(h[12:])
	if string(h[:8]) != "EFI PART" || length < 92 || int64(length) > sector {
		return table{}, errors.New("no GPT")
	}
	sum := binary.LittleEndian.Uint32(h[16:])
	checked := bytes.Clone(h[:length])
	clear(checked[16:20])
	at := binary.LittleEndian.Uint64(h[72:])
	count, each := binary.LittleEndian.Uint32(h[80:]), binary.LittleEndian.Uint32(h[84:])
	if crc32.ChecksumIEEE(checked) != sum || at < 2 || at >= uint64(size/sector) || count == 0 || count > 1024 || each < 128 || each > 1024 || each%128 != 0 {
		return table{}, errors.New("invalid GPT")
	}
	all := make([]byte, int64(count)*int64(each))
	if _, err := r.ReadAt(all, int64(at)*sector); err != nil {
		return table{}, err
	}
	if crc32.ChecksumIEEE(all) != binary.LittleEndian.Uint32(h[88:]) {
		return table{}, errors.New("invalid GPT entries")
	}
	t := table{id: hex.EncodeToString(h[56:72])}
	for e := range slices.Chunk(all, int(each)) {
		if bytes.Equal(e[:16], make([]byte, 16)) {
			continue
		}
		first, last := binary.LittleEndian.Uint64(e[32:]), binary.LittleEndian.Uint64(e[40:])
		if first == 0 || last < first || last >= uint64(size/sector) {
			return table{}, errors.New("GPT partition out of the disk")
		}
		var name []uint16
		for i := 56; i < 128; i += 2 {
			c := binary.LittleEndian.Uint16(e[i:])
			if c == 0 {
				break
			}
			name = append(name, c)
		}
		t.entries = append(t.entries, entry{id: hex.EncodeToString(e[16:32]), kind: hex.EncodeToString(e[:16]), name: string(utf16.Decode(name)),
			offset: int64(first) * sector, size: int64(last-first+1) * sector})
	}
	return t, nil
}
