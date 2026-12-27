package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/vminit"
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
)

// mountOffice opens the disk through dm-verity, mounts its EROFS read-only
// and prepares it as the root LibreOffice runs in: its own /proc, a /dev
// of null, zero and random alone, a /tmp in memory, and work seen at the
// same path. Without it, the office documents are not converted.
func mountOffice(work string) (string, error) {
	b, err := os.ReadFile(officeVerity)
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
	device, err := vminit.OpenVerity("office", officeDisk, b)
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
