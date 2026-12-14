package transfer

import (
	"errors"
	"os"
	"syscall"
)

// DefaultDevice is the virtio-serial files port.
const DefaultDevice = "/dev/virtio-ports/net.osixia.atoll.files"

// openRegular opens a file to send without following a link put in its place
// since the offer.
func openRegular(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

// freeSpace returns the bytes available to the user under path.
func freeSpace(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

func isNotEmpty(err error) bool { return errors.Is(err, syscall.ENOTEMPTY) }

// markOrigin: Linux has no mark of the origin of a file.
func markOrigin(*os.File) error { return nil }
