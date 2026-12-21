package isletimages

import (
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func openImmutable(dir, print, name string, owner uint32) (*os.File, error) {
	if !validPrint.MatchString(print) || filepath.Base(name) != name {
		return nil, ErrDisk
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, filepath.Join(dir, print, name), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || st.Uid != owner || st.Nlink != 1 || info.Mode().Perm()&0222 != 0 {
		f.Close()
		return nil, ErrDisk
	}
	return f, nil
}
func OpenReference(dir, print string) (*os.File, error) {
	return openImmutable(dir, print, diskFile, uint32(os.Geteuid()))
}
func ReadMetadata(dir, print, name string, max int64) ([]byte, error) {
	return ReadMetadataOf(dir, print, name, max, uint32(os.Geteuid()))
}

// ReadMetadataOf is ReadMetadata for the images owner keeps (HasOf).
func ReadMetadataOf(dir, print, name string, max int64, owner uint32) ([]byte, error) {
	f, err := openImmutable(dir, print, name, owner)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errors.New("image metadata too large")
	}
	return data, nil
}
