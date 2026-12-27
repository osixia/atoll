package vminit

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// verityBlock is the size of the blocks of the disks of the images and of
// their hash trees (sysvm_verity, scripts/sysvm-image.sh).
const verityBlock = 4096

// OpenVerity opens disk, a read-only disk of the image followed by its
// dm-verity hash tree, by params, which the initramfs carries, itself
// checked by osixia-atoll-agent before the start. It gives the device to
// mount: a block that differs from the one built is not read, the kernel
// answers an error.
func OpenVerity(name, disk string, params []byte) (string, error) {
	p, err := parseVerity(params)
	if err != nil {
		return "", err
	}
	return verityDevice(name, disk, p)
}

// verityParams are those of the hash tree of a disk.
type verityParams struct {
	dataBlocks, hashStart uint64
	rootHash, salt        string
}

// parseVerity reads them, strictly: each key once, the root hash
// and the salt of SHA-256.
func parseVerity(b []byte) (verityParams, error) {
	var p verityParams
	seen := map[string]bool{}
	for line := range strings.Lines(string(b)) {
		key, value, ok := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		if !ok || seen[key] {
			return p, fmt.Errorf("verity: line %q", line)
		}
		seen[key] = true
		var err error
		switch key {
		case "data-blocks":
			p.dataBlocks, err = strconv.ParseUint(value, 10, 64)
		case "hash-start":
			p.hashStart, err = strconv.ParseUint(value, 10, 64)
		case "root-hash":
			p.rootHash = value
		case "salt":
			p.salt = value
		default:
			err = errors.New("unknown key")
		}
		if err != nil {
			return p, fmt.Errorf("verity: %s: %v", key, err)
		}
	}
	for _, h := range []string{p.rootHash, p.salt} {
		if b, err := hex.DecodeString(h); err != nil || len(b) != 32 {
			return p, errors.New("verity: root hash or salt")
		}
	}
	if p.dataBlocks == 0 || p.hashStart < p.dataBlocks || p.dataBlocks > 1<<40 {
		return p, errors.New("verity: blocks")
	}
	return p, nil
}

// table is the dm-verity table of disk: data and hash tree on the same
// device, an error for any block that differs.
func (p verityParams) table(disk string) string {
	return fmt.Sprintf("1 %s %s %d %d %d %d sha256 %s %s", disk, disk, verityBlock, verityBlock, p.dataBlocks, p.hashStart, p.rootHash, p.salt)
}

// verityDevice makes the device-mapper device name of disk by the table of
// p, read only, and gives its path.
func verityDevice(name, disk string, p verityParams) (string, error) {
	control, err := os.OpenFile("/dev/mapper/control", os.O_RDWR, 0)
	if err != nil {
		return "", err
	}
	defer control.Close()
	header := func(size int, flags uint32) unix.DmIoctl {
		h := unix.DmIoctl{Version: [3]uint32{4, 0, 0}, Data_size: uint32(size), Data_start: uint32(unsafe.Sizeof(unix.DmIoctl{})), Flags: flags}
		copy(h.Name[:len(h.Name)-1], name)
		return h
	}
	ioctl := func(request uint, buf []byte) error {
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, control.Fd(), uintptr(request), uintptr(unsafe.Pointer(&buf[0])))
		if errno != 0 {
			return errno
		}
		return nil
	}
	encode := func(h unix.DmIoctl, rest []byte) []byte {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.NativeEndian, h)
		b.Write(rest)
		return b.Bytes()
	}
	size := int(unsafe.Sizeof(unix.DmIoctl{}))
	created := encode(header(size, 0), nil)
	if err := ioctl(unix.DM_DEV_CREATE, created); err != nil {
		return "", fmt.Errorf("dm create: %w", err)
	}
	var made unix.DmIoctl
	_ = binary.Read(bytes.NewReader(created), binary.NativeEndian, &made)
	params := append([]byte(p.table(disk)), 0)
	for len(params)%8 != 0 {
		params = append(params, 0)
	}
	specSize := int(unsafe.Sizeof(unix.DmTargetSpec{}))
	spec := unix.DmTargetSpec{Length: p.dataBlocks * verityBlock / 512, Next: uint32(specSize + len(params))}
	copy(spec.Target_type[:], "verity")
	var rest bytes.Buffer
	_ = binary.Write(&rest, binary.NativeEndian, spec)
	rest.Write(params)
	load := header(size+rest.Len(), unix.DM_READONLY_FLAG)
	load.Target_count = 1
	if err := ioctl(unix.DM_TABLE_LOAD, encode(load, rest.Bytes())); err != nil {
		return "", fmt.Errorf("dm table: %w", err)
	}
	if err := ioctl(unix.DM_DEV_SUSPEND, encode(header(size, 0), nil)); err != nil {
		return "", fmt.Errorf("dm resume: %w", err)
	}
	// devtmpfs names it by its minor.
	return fmt.Sprintf("/dev/dm-%d", unix.Minor(made.Dev)), nil
}
