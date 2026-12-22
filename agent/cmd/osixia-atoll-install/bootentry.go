package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/osixia/atoll/agent/internal/efivar"
)

// The restart at the end of an installation with the strengthened chain
// (ARCHITECTURE.md 6.0, « Fin de l'installation »): a boot entry for the
// systemd-boot of the disk's EFI partition, then BootNext to it, so that
// the next start goes to the installed system, the key of the ISO plugged
// or not, and the first start clears the TPM at once (ARCHITECTURE.md
// 6.0.1, « Premier démarrage »). The entry is made again at each
// installation, an entry of a former one reused when it is the same.

// bootLoaderPath is systemd-boot on the EFI partition (bootFiles).
const bootLoaderPath = `\EFI\BOOT\BOOTX64.EFI`

// bootEntryName is the description of the entry, shown by the firmware.
const bootEntryName = "Osixia Atoll"

// bootVarAttrs: non-volatile, boot and runtime access.
const bootVarAttrs = 0x7

var bootVar = regexp.MustCompile(`^Boot([0-9A-F]{4})-` + efiGlobal + `$`)

// bootNext makes the boot entry of the EFI partition esp, whose GPT
// partition UUID is uuid, and sets BootNext to it.
func (c chainPaths) bootNext(classBlock string, esp part) error {
	option, err := espLoadOption(classBlock, esp)
	if err != nil {
		return err
	}
	number, err := c.bootEntry(option)
	if err != nil {
		return err
	}
	if err := efivar.Write(filepath.Join(c.efivars, fmt.Sprintf("Boot%04X-%s", number, efiGlobal)), bootVarAttrs, option); err != nil {
		return err
	}
	next := binary.LittleEndian.AppendUint16(nil, number)
	if err := efivar.Write(filepath.Join(c.efivars, "BootNext-"+efiGlobal), bootVarAttrs, next); err != nil {
		return err
	}
	// Read back: a firmware that kept nothing restarts on the key.
	for _, v := range []struct {
		name string
		want []byte
	}{{fmt.Sprintf("Boot%04X", number), option}, {"BootNext", next}} {
		b, err := os.ReadFile(filepath.Join(c.efivars, v.name+"-"+efiGlobal))
		if err != nil || len(b) < 4 || !bytes.Equal(b[4:], v.want) {
			return fmt.Errorf("%s not kept by the firmware", v.name)
		}
	}
	return nil
}

// bootEntry is the number of the entry with that option, else the first
// free one.
func (c chainPaths) bootEntry(option []byte) (uint16, error) {
	entries, err := os.ReadDir(c.efivars)
	if err != nil {
		return 0, err
	}
	used := map[uint16]bool{}
	for _, e := range entries {
		m := bootVar.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, _ := strconv.ParseUint(m[1], 16, 16)
		used[uint16(n)] = true
		b, err := os.ReadFile(filepath.Join(c.efivars, e.Name()))
		if err == nil && len(b) >= 4 && bytes.Equal(b[4:], option) {
			return uint16(n), nil
		}
	}
	for n := uint16(0); n < 0xFFFF; n++ {
		if !used[n] {
			return n, nil
		}
	}
	return 0, errors.New("no free boot entry")
}

// espLoadOption is the EFI_LOAD_OPTION of systemd-boot on esp: active, its
// description, and the device path of the partition (by its number, place
// and GPT UUID, in the disk's logical blocks) then of the file.
func espLoadOption(classBlock string, esp part) ([]byte, error) {
	name := filepath.Base(esp.Node)
	dir, err := filepath.EvalSymlinks(filepath.Join(classBlock, name))
	if err != nil {
		return nil, err
	}
	read := func(path string) (uint64, error) {
		b, err := readBounded(path, 32)
		if err != nil {
			return 0, err
		}
		return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	number, err := read(filepath.Join(dir, "partition"))
	if err != nil {
		return nil, fmt.Errorf("EFI partition number: %w", err)
	}
	start, err := read(filepath.Join(dir, "start"))
	if err != nil {
		return nil, err
	}
	size, err := read(filepath.Join(dir, "size"))
	if err != nil {
		return nil, err
	}
	block, err := read(filepath.Join(filepath.Dir(dir), "queue/logical_block_size"))
	if err != nil {
		return nil, err
	}
	// sysfs counts in sectors of 512 bytes, the device path in blocks.
	if block < 512 || block%512 != 0 || number == 0 || number > 0xFFFFFFFF || start*512%block != 0 || size*512%block != 0 {
		return nil, errors.New("EFI partition: unexpected geometry")
	}
	guid, err := gptGUID(esp.UUID)
	if err != nil {
		return nil, err
	}
	// The hard drive media device path (type 4, subtype 1).
	hd := []byte{4, 1, 42, 0}
	hd = binary.LittleEndian.AppendUint32(hd, uint32(number))
	hd = binary.LittleEndian.AppendUint64(hd, start*512/block)
	hd = binary.LittleEndian.AppendUint64(hd, size*512/block)
	hd = append(hd, guid...)
	hd = append(hd, 2, 2) // GPT, GUID signature
	// The file path media device path (type 4, subtype 4).
	file := utf16z(bootLoaderPath)
	fp := []byte{4, 4}
	fp = binary.LittleEndian.AppendUint16(fp, uint16(4+len(file)))
	fp = append(fp, file...)
	paths := append(append(hd, fp...), 0x7f, 0xff, 4, 0)
	option := binary.LittleEndian.AppendUint32(nil, 1) // LOAD_OPTION_ACTIVE
	option = binary.LittleEndian.AppendUint16(option, uint16(len(paths)))
	option = append(option, utf16z(bootEntryName)...)
	return append(option, paths...), nil
}

// gptGUID is a GUID as the firmware keeps it: its first three fields
// little-endian.
func gptGUID(uuid string) ([]byte, error) {
	if !uuidPattern.MatchString(uuid) {
		return nil, errors.New("invalid EFI partition UUID")
	}
	hex := strings.ReplaceAll(uuid, "-", "")
	b := make([]byte, 16)
	for i := range b {
		v, err := strconv.ParseUint(hex[2*i:2*i+2], 16, 8)
		if err != nil {
			return nil, err
		}
		b[i] = byte(v)
	}
	for _, r := range [][2]int{{0, 4}, {4, 6}, {6, 8}} {
		for i, j := r[0], r[1]-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
	}
	return b, nil
}

// utf16z is s in UTF-16LE, ended by a null character.
func utf16z(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return append(b, 0, 0)
}
