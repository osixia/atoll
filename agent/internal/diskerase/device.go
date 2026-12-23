package diskerase

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// device is a disk of this computer, read and written without the cache of
// the kernel, so that an answer is the disk's.
type device struct{ *os.File }

// OpenDevice opens the disk at path to erase it.
func OpenDevice(path string) (Disk, error) {
	f, err := os.OpenFile(path, os.O_RDWR|unix.O_DIRECT|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return device{f}, nil
}

func (d device) Buffer(size int) ([]byte, error) {
	return unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
}

func (d device) Discard(off, size int64) error {
	r := [2]uint64{uint64(off), uint64(size)}
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, d.Fd(), unix.BLKDISCARD, uintptr(unsafe.Pointer(&r))); e != 0 {
		return e
	}
	return nil
}
