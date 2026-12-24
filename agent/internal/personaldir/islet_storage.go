package personaldir

import (
	"errors"
	"os"
	"regexp"

	"github.com/osixia/atoll/contracts/agentipc"
	"golang.org/x/sys/unix"
)

var isletStorageID = regexp.MustCompile(`^` + agentipc.IsletIDPattern + `$`)

// OpenIsletStorage opens the private directory for the disk and firmware of
// an islet. Callers must publish it from this descriptor, because the session
// can rename the private directory's ancestor inside the vault.
func (d *Dir) OpenIsletStorage(id string, uid, gid int) (*os.File, error) {
	if !isletStorageID.MatchString(id) || uid <= 0 || gid <= 0 || uid == d.uid || uid == self() ||
		uint64(uid) >= uint64(^uint32(0)) || uint64(gid) >= uint64(^uint32(0)) {
		return nil, errors.New("personaldir: invalid islet identity")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.paused {
		return nil, ErrPaused
	}
	base := int(d.f.Fd())
	if err := unix.Mkdirat(base, "islets", 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	parent, err := noLinks(base, "islets", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	if err := privateDirectory(parent, self(), -1); err != nil {
		return nil, err
	}
	createErr := unix.Mkdirat(parent, id, 0700)
	if createErr != nil && !errors.Is(createErr, unix.EEXIST) {
		return nil, createErr
	}
	fd, err := noLinks(parent, id, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), id)
	if createErr == nil {
		// The parent is private to the service, so the VM cannot replace the
		// directory entry even once it owns the directory itself.
		err = errors.Join(unix.Fchown(fd, uid, gid), unix.Fchmod(fd, 0700))
		if err != nil {
			_ = f.Close()
			return nil, errors.Join(err, unix.Unlinkat(parent, id, unix.AT_REMOVEDIR))
		}
	}
	if err := privateDirectory(fd, uid, gid); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := unix.Fsync(parent); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func privateDirectory(fd, uid, gid int) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if stat.Mode != unix.S_IFDIR|0700 || int(stat.Uid) != uid || (gid >= 0 && int(stat.Gid) != gid) {
		return errors.New("personaldir: unexpected islet directory ownership or permissions")
	}
	return nil
}

// PublishIsletStorage makes the open storage directory visible to libvirt.
// The caller is the vault service, in the host mount namespace. Parent is an
// open, root-owned directory reserved for the service under /run.
func PublishIsletStorage(storage, parent *os.File, id string) error {
	if !isletStorageID.MatchString(id) || storage.Name() != id {
		return errors.New("personaldir: invalid islet mount identity")
	}
	parentFD := int(parent.Fd())
	var stat unix.Stat_t
	if err := unix.Fstat(parentFD, &stat); err != nil {
		return err
	}
	if stat.Uid != 0 || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&0022 != 0 {
		return errors.New("personaldir: unsafe islet mount parent")
	}
	// A preexisting mount or directory must be reconciled by the caller.
	// Never stack a new mount over a directory that may still serve QEMU.
	if err := unix.Mkdirat(parentFD, id, 0700); err != nil {
		return err
	}
	if err := attachIsletStorage(int(storage.Fd()), parentFD, id); err != nil {
		return errors.Join(err, unix.Unlinkat(parentFD, id, unix.AT_REMOVEDIR))
	}
	return nil
}

func attachIsletStorage(source, parent int, id string) error {
	tree, err := unix.OpenTree(source, "", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_EMPTY_PATH)
	if err != nil {
		return err
	}
	defer unix.Close(tree)
	if err := unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH, &unix.MountAttr{
		Attr_set: unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC,
	}); err != nil {
		return err
	}
	return unix.MoveMount(tree, "", parent, id, unix.MOVE_MOUNT_F_EMPTY_PATH)
}

// ReadIsletStorage opens the directory OpenIsletStorage made for the islet
// id, in a vault mounted read-only for an export: it makes and repairs
// nothing, and refuses one that is missing or not exactly the islet's.
func (d *Dir) ReadIsletStorage(id string, uid, gid int) (*os.File, error) {
	if !isletStorageID.MatchString(id) || uid <= 0 || gid <= 0 {
		return nil, errors.New("personaldir: invalid islet identity")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.paused {
		return nil, ErrPaused
	}
	parent, err := noLinks(int(d.f.Fd()), "islets", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	if err := privateDirectory(parent, self(), -1); err != nil {
		return nil, err
	}
	fd, err := noLinks(parent, id, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	if err := privateDirectory(fd, uid, gid); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), id), nil
}
