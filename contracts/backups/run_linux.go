package backups

import (
	"context"
	"syscall"

	"github.com/osixia/atoll/contracts/diskimage"
)

// runConfined runs qemu-img with Landlock and seccomp (diskimage): it reads
// the file at path alone, writes it only when edit, and opens no socket; it
// is killed with the worker, never keeping a disk open after it.
func runConfined(ctx context.Context, path string, edit bool, args ...string) (string, error) {
	out, err := diskimage.Tools{}.ConfinedDisk(ctx, path, edit, args...)
	return string(out), err
}

// fileSystem identifies the file system holding path: for ext4, that of the
// computer and of the spaces, its own UUID, the same at every mount.
func fileSystem(path string) (uint64, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return 0, err
	}
	return uint64(uint32(fs.Fsid.X__val[0])) | uint64(uint32(fs.Fsid.X__val[1]))<<32, nil
}
