package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/diskimage"
)

// inspectImage checks the disk of an image nobody trusted signed
// (ARCHITECTURE.md 12.5), before osixia-atoll-agent publishes it or lets an
// islet stand on it: qemu-img alone reads its structure, confined, under
// the account of tools. The file is the one osixia-atoll-agent holds, its
// own and read only for all: nobody changes it after this check.
func inspectImage(ctx context.Context, r *vaultv1.ImageInspection, tools diskimage.Tools) error {
	if !filepath.IsAbs(r.GetPath()) || filepath.Clean(r.Path) != r.Path || r.Capacity <= 0 {
		return errors.New("invalid image")
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, r.Path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), r.Path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Mode&0222 != 0 ||
		uint64(st.Dev) != r.Device || st.Ino != r.Inode {
		return errors.New("not the image osixia-atoll-agent holds")
	}
	return tools.InspectReference(ctx, f, r.Capacity, r.Backing)
}
