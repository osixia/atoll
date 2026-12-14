package updater

import (
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
)

const Socket = `\\.\pipe\osixia-atoll-guest-update`

var DefaultBase = filepath.Join(os.Getenv("ProgramFiles"), "OsixiaAtoll", "guest")

func openRead(path string) (*os.File, error) { return os.Open(path) }
func replace(from, to string) error {
	f, e := windows.UTF16PtrFromString(from)
	if e != nil {
		return e
	}
	t, e := windows.UTF16PtrFromString(to)
	if e != nil {
		return e
	}
	return windows.MoveFileEx(f, t, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
func syncDirectory(string) error { return nil }
func administrator() bool        { return windows.GetCurrentProcessToken().IsElevated() }
func protectedMetadata(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errRefused
	}
	return nil
}
