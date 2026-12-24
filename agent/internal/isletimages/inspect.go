package isletimages

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/contracts/isletfile"
)

// inspectedFile, beside an image, tells that its disk was inspected: written
// by root in a directory of root alone, the disk never changing after. An
// image is thus inspected once, not at each start of its islets.
const inspectedFile = "inspected"

// Inspect checks the structure of the disk of the image of manifest m, open
// in disk, in a confined process (ARCHITECTURE.md 12.5): this package, which
// runs as root, never parses it.
type Inspect func(ctx context.Context, disk *os.File, m isletfile.Manifest) error

// ErrInspection refuses an image whose disk is not one an islet may stand on.
var ErrInspection = errors.New("Le disque de cet îlot n’a pas passé les vérifications.")

// ErrUninspected refuses an image whose disk is not inspected yet, or could
// not be.
var ErrUninspected = errors.New("Le disque de cet îlot n’a pas pu être vérifié. Réessayez.")

// inspected gives the check of the directory of a copy about to be
// published: its very disk inspected, then noted so. Nil without inspect.
func inspected(m isletfile.Manifest, inspect Inspect) func(context.Context, string) error {
	if inspect == nil {
		return nil
	}
	return func(ctx context.Context, directory string) error {
		disk, err := os.OpenFile(filepath.Join(directory, diskFile), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer disk.Close()
		if err := inspect(ctx, disk, m); err != nil {
			return err
		}
		return writeReadOnly(filepath.Join(directory, inspectedFile), nil)
	}
}

// InspectChain makes sure that the image of print kept in dir and those under
// it (Chain) may carry an islet: each is trusted, by its manifest and its
// signature as kept, was inspected before, or is inspected now. Without
// inspect, one to inspect is ErrUninspected.
func InspectChain(ctx context.Context, dir, common, print string, trusted func(manifest, signature []byte) bool, inspect Inspect) error {
	_, err := walkChain(dir, common, print, uint32(os.Geteuid()), func(where, hash string) error {
		return inspectKept(ctx, where, hash, trusted, inspect)
	})
	return err
}

func inspectKept(ctx context.Context, dir, print string, trusted func(manifest, signature []byte) bool, inspect Inspect) error {
	manifest, err := ReadMetadata(dir, print, manifestFile, isletfile.MaxManifest)
	if err != nil {
		return ErrChain
	}
	signature, err := ReadMetadata(dir, print, signatureFile, 4096)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrDisk
	}
	m, err := isletfile.ParseManifest(manifest)
	if err != nil || m.Disk.SHA256 != print {
		return ErrDisk
	}
	if trusted != nil && trusted(manifest, signature) {
		return nil
	}
	// The directory held from here on: the session may rename its space
	// meanwhile, never redirect what is read nor written.
	how := unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS}
	directory, err := unix.Openat2(unix.AT_FDCWD, filepath.Join(dir, print), &how)
	if err != nil {
		return ErrDisk
	}
	defer unix.Close(directory)
	var st unix.Stat_t
	if err := unix.Fstat(directory, &st); err != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return ErrDisk
	}
	if unix.Fstatat(directory, inspectedFile, &st, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == uint32(os.Geteuid()) {
		return nil
	}
	if inspect == nil {
		return ErrUninspected
	}
	fd, err := unix.Openat(directory, diskFile, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrDisk
	}
	disk := os.NewFile(uintptr(fd), diskFile)
	defer disk.Close()
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Mode&0222 != 0 {
		return ErrDisk
	}
	if err := inspect(ctx, disk, m); err != nil {
		return err
	}
	// Empty is enough, and nothing to complete after an interruption.
	note, err := unix.Openat(directory, inspectedFile, unix.O_WRONLY|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0444)
	if err != nil {
		return err
	}
	return errors.Join(unix.Fsync(note), unix.Close(note), unix.Fsync(directory))
}
