// Package nolink opens a path without following any link, one component at a
// time. systemd answers ENOSYS to openat2 in a unit with RestrictSUIDSGID=,
// whose filter cannot read its options: what such a unit runs opens its
// paths here, never by openat2 (ARCHITECTURE.md 10, « Services »).
package nolink

import (
	"errors"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

var errPath = errors.New("invalid path")

const step = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// Dir opens the directory at an absolute path, as openat2 would with
// RESOLVE_NO_SYMLINKS.
func Dir(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, errPath
	}
	root, err := unix.Open("/", step, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(root)
	name := strings.TrimPrefix(path, "/")
	if name == "" {
		return unix.Openat(root, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	}
	return walk(root, name, unix.O_RDONLY|unix.O_DIRECTORY, false)
}

// Beneath opens name, a path below dir, as openat2 would with
// RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS and RESOLVE_NO_XDEV.
func Beneath(dir int, name string, flags int) (int, error) {
	return walk(dir, name, flags, true)
}

func walk(dir int, name string, flags int, sameMount bool) (int, error) {
	parts := strings.Split(name, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return -1, errPath
		}
	}
	var mount uint64
	if sameMount {
		var err error
		if mount, err = mountOf(dir); err != nil {
			return -1, err
		}
	}
	at := dir
	for i, part := range parts {
		how := step
		if i == len(parts)-1 {
			how = flags | unix.O_NOFOLLOW | unix.O_CLOEXEC
		}
		next, err := unix.Openat(at, part, how, 0)
		if at != dir {
			unix.Close(at)
		}
		if err != nil {
			return -1, err
		}
		if sameMount {
			if m, err := mountOf(next); err != nil || m != mount {
				unix.Close(next)
				return -1, errors.Join(err, unix.EXDEV)
			}
		}
		at = next
	}
	return at, nil
}

func mountOf(fd int) (uint64, error) {
	var st unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &st); err != nil {
		return 0, err
	}
	if st.Mask&unix.STATX_MNT_ID == 0 {
		return 0, unix.ENOTSUP
	}
	return st.Mnt_id, nil
}
