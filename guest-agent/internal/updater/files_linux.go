package updater

import (
	"os"
	"syscall"
)

const DefaultBase = "/usr/local/lib/osixia-atoll/guest"
const Socket = "/run/osixia-atoll-guest-update.sock"

func openRead(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}
func replace(from, to string) error { return os.Rename(from, to) }
func syncDirectory(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func administrator() bool { return os.Geteuid() == 0 }
func protectedMetadata(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || !st.Mode().IsRegular() || st.Mode().Perm()&022 != 0 {
		return errRefused
	}
	return nil
}
