package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The image of LibreOffice (scripts/build-convertvm.sh): an EROFS on the
// read-only disk of the VM, followed by its dm-verity hash tree, whose root
// hash is in the initramfs, itself checked by osixia-atoll-agent before the
// start. A block of the disk that differs from the one built is not read:
// the kernel answers an error, and the document is not converted.
const (
	officeDisk   = "/dev/vda"
	officeVerity = "/etc/office.verity"
	officeRoot   = "/office"
	officeBlock  = 4096
)

// verityParams are those of the hash tree of the disk.
type verityParams struct {
	dataBlocks, hashStart uint64
	rootHash, salt        string
}

// parseVerity reads officeVerity, strictly: each key once, the root hash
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

// table is the dm-verity table of the disk: data and hash tree on the same
// device, an error for any block that differs.
func (p verityParams) table() string {
	return fmt.Sprintf("1 %s %s %d %d %d %d sha256 %s %s", officeDisk, officeDisk, officeBlock, officeBlock, p.dataBlocks, p.hashStart, p.rootHash, p.salt)
}

// mountOffice opens the disk through dm-verity, mounts its EROFS read-only
// and prepares it as the root LibreOffice runs in: its own /proc, a /dev
// of null, zero and random alone, a /tmp in memory, and work seen at the
// same path. Without it, the office documents are not converted.
func mountOffice(work string) (string, error) {
	b, err := os.ReadFile(officeVerity)
	if err != nil {
		return "", err
	}
	p, err := parseVerity(b)
	if err != nil {
		return "", err
	}
	// The disk appears as its driver probes it.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err = os.Stat(officeDisk); err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		return "", err
	}
	device, err := verityDevice("office", p)
	if err != nil {
		return "", err
	}
	if err := os.Mkdir(officeRoot, 0o755); err != nil {
		return "", err
	}
	const ro = syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV
	if err := syscall.Mount(device, officeRoot, "erofs", ro, ""); err != nil {
		return "", fmt.Errorf("mount %s: %w", device, err)
	}
	mounts := []struct {
		source, dir, fs string
		flags           uintptr
		data            string
	}{
		{"proc", "/proc", "proc", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC, "hidepid=invisible"},
		{"tmpfs", "/dev", "tmpfs", syscall.MS_NOSUID | syscall.MS_NOEXEC, "mode=0755,size=64k"},
		{"tmpfs", "/tmp", "tmpfs", syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC, "mode=1777,size=64m"},
		{work, work, "", syscall.MS_BIND, ""},
	}
	for _, m := range mounts {
		if err := syscall.Mount(m.source, filepath.Join(officeRoot, m.dir), m.fs, m.flags, m.data); err != nil {
			return "", fmt.Errorf("mount %s: %w", m.dir, err)
		}
	}
	for _, d := range []struct {
		name         string
		major, minor uint32
	}{{"null", 1, 3}, {"zero", 1, 5}, {"random", 1, 8}, {"urandom", 1, 9}} {
		if err := syscall.Mknod(filepath.Join(officeRoot, "dev", d.name), syscall.S_IFCHR|0o666, int(unix.Mkdev(d.major, d.minor))); err != nil {
			return "", fmt.Errorf("dev %s: %w", d.name, err)
		}
	}
	return officeRoot, nil
}

// verityDevice makes the device-mapper device name of the table of p, read
// only, and gives its path.
func verityDevice(name string, p verityParams) (string, error) {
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
	params := append([]byte(p.table()), 0)
	for len(params)%8 != 0 {
		params = append(params, 0)
	}
	specSize := int(unsafe.Sizeof(unix.DmTargetSpec{}))
	spec := unix.DmTargetSpec{Length: p.dataBlocks * officeBlock / 512, Next: uint32(specSize + len(params))}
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
