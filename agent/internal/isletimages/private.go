package isletimages

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Private holds descriptors to the immutable references in one open personal
// space. The session may rename that space, but can never redirect our writes.
// Files are exposed through pinned descriptors only to reuse the same bounded
// hashing writer as the common store.
type Private struct{ images *os.File }

func OpenPrivate(space string, owner int) (*Private, error) {
	if !filepath.IsAbs(space) || owner < 1 {
		return nil, errors.New("invalid personal space")
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, space, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Uid != uint32(owner) {
		return nil, errors.New("personal space belongs to another account")
	}
	islets, err := privateDir(fd, "islets", owner, false)
	if err != nil {
		return nil, err
	}
	defer unix.Close(islets)
	refs, err := privateDir(islets, "references", owner, true)
	if err != nil {
		return nil, err
	}
	defer unix.Close(refs)
	images, err := privateDir(refs, "images", owner, true)
	if err != nil {
		return nil, err
	}
	return &Private{images: os.NewFile(uintptr(images), "private images")}, nil
}

func privateDir(parent int, name string, owner int, immutable bool) (int, error) {
	mode := uint32(0700)
	if immutable {
		mode = 0755
	}
	if err := unix.Mkdirat(parent, name, mode); err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, err
	}
	fd, err := unix.Openat2(parent, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return -1, err
	}
	fail := func(err error) (int, error) { unix.Close(fd); return -1, err }
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fail(err)
	}
	if st.Uid != uint32(owner) && st.Uid != uint32(os.Geteuid()) {
		return fail(errors.New("private references belong to another account"))
	}
	if immutable {
		if err := unix.Fchown(fd, os.Geteuid(), -1); err != nil {
			return fail(err)
		}
		if err := unix.Fchmod(fd, mode); err != nil {
			return fail(err)
		}
	} else if st.Uid == uint32(os.Geteuid()) && os.Geteuid() != owner {
		if err := unix.Fchown(fd, owner, -1); err != nil {
			return fail(err)
		}
	}
	if err := unix.Fsync(parent); err != nil {
		return fail(err)
	}
	return fd, nil
}

func (p *Private) Images() string { return fmt.Sprintf("/proc/self/fd/%d", p.images.Fd()) }
func (p *Private) Close() error   { return p.images.Close() }

// UseCommon makes the signed relative parent path of a personal layer work
// over the common image of print (ARCHITECTURE.md 12.9): a link beside the
// personal images to this exact root-owned common reference, nothing else.
func (p *Private) UseCommon(common, print string) error {
	if !validPrint.MatchString(print) || !filepath.IsAbs(common) || !Has(common, print) {
		return errors.New("parent unavailable")
	}
	path := filepath.Join(common, print)
	info, err := os.Lstat(filepath.Join(p.Images(), print))
	if err == nil {
		if info.IsDir() {
			return nil
		}
		target, e := os.Readlink(filepath.Join(p.Images(), print))
		if e == nil && target == path {
			return nil
		}
		return errors.New("private image entry is not the expected common reference")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := unix.Symlinkat(path, int(p.images.Fd()), print); err != nil {
		return err
	}
	return p.images.Sync()
}

// Linked tells whether dir, personal images, links to the common image of
// print (UseCommon), kept there.
func Linked(dir, common, print string) bool {
	return linkedOf(dir, common, print, uint32(os.Geteuid()))
}

func linkedOf(dir, common, print string, owner uint32) bool {
	if !validPrint.MatchString(print) {
		return false
	}
	info, err := os.Lstat(filepath.Join(dir, print))
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return false
	}
	target, err := os.Readlink(filepath.Join(dir, print))
	return err == nil && target == filepath.Join(common, print) && HasOf(common, print, owner)
}
