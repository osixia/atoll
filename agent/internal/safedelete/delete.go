// Package safedelete removes one known entry by descriptors. It never follows
// links or crosses a mount, including a bind mount in a session-owned tree.
package safedelete

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const maxEntries = 1_000_000

func open(parent int, name string) (int, error) {
	return unix.Openat2(parent, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
}

// Remove is idempotent. parent is fixed by the agent; name is a single entry.
// Entries are bounded per attempt, with errors left for a later retry.
func Remove(ctx context.Context, parent, name string) error {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || !filepath.IsAbs(parent) {
		return errors.New("invalid deletion target")
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, parent, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	left := maxEntries
	if err := remove(ctx, fd, name, 0, &left); err != nil {
		return err
	}
	return unix.Fsync(fd)
}

func remove(ctx context.Context, parent int, name string, depth int, left *int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > 128 || *left <= 0 {
		return errors.New("deletion limit reached")
	}
	*left--
	var st unix.Stat_t
	if err := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return nil
	} else if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		err := unix.Unlinkat(parent, name, 0)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	fd, err := open(parent, name)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	for {
		names, err := f.Readdirnames(256)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		for _, child := range names {
			if err := remove(ctx, fd, child, depth+1, left); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	if err := unix.Fsync(fd); err != nil {
		return err
	}
	err = unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}
