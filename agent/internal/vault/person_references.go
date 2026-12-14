package vault

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/osixia/atoll/contracts/agentipc"
	"golang.org/x/sys/unix"
)

// publishReferences makes the personal references of the person readable by
// the QEMU of their islets, read-only, below a directory only the islet
// accounts traverse: the session can rename the folders of its space, so the
// tree is opened by descriptor and must be the agent's (root, 0755), never
// one the session made. A space without personal references is no error.
func (v *Vaults) publishReferences(ctx context.Context, w who) error {
	if v.ReferenceMounts == "" {
		return errors.New("personal references cannot be published")
	}
	release, err := v.lockIsletStorage(ctx, w.person)
	if err != nil {
		return err
	}
	defer release()
	exists, open, err := v.state(w)
	if err != nil {
		return err
	}
	space := v.space(w.person)
	if !open {
		if exists {
			return errors.New("the vault of this person is closed")
		}
		space = filepath.Join(agentipc.People, strconv.FormatUint(uint64(w.uid), 10), w.person)
	}
	how := &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV}
	// The vault is mounted on the space: reaching it crosses that mount,
	// through directories of root alone; inside, no mount is crossed.
	base, err := unix.Openat2(unix.AT_FDCWD, space, &unix.OpenHow{Flags: how.Flags, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return err
	}
	defer unix.Close(base)
	refs, err := unix.Openat2(base, "islets/references", how)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(refs)
	var st unix.Stat_t
	if err := unix.Fstat(refs, &st); err != nil {
		return err
	}
	if st.Uid != 0 || st.Mode != unix.S_IFDIR|0755 {
		return errors.New("personal references are not the agent's")
	}
	group, err := user.LookupGroup(agentipc.IsletsGroup)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return err
	}
	if err := v.rootDir(v.ReferenceMounts, 0710); err != nil {
		return err
	}
	if err := os.Chown(v.ReferenceMounts, 0, gid); err != nil {
		return err
	}
	path := filepath.Join(v.ReferenceMounts, w.person)
	if mounted, err := v.Mounted(path); err != nil {
		return err
	} else if mounted {
		found, err := os.Lstat(path)
		if err != nil {
			return err
		}
		expected := os.NewFile(uintptr(refs), "references")
		info, err := expected.Stat()
		if err != nil {
			return err
		}
		if !os.SameFile(info, found) {
			return errors.New("other references are already published for this person")
		}
		return nil
	}
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	tree, err := unix.OpenTree(refs, "", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_EMPTY_PATH)
	if err != nil {
		return err
	}
	defer unix.Close(tree)
	if err := unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH, &unix.MountAttr{
		Attr_set: unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC,
	}); err != nil {
		return err
	}
	return unix.MoveMount(tree, "", unix.AT_FDCWD, path, unix.MOVE_MOUNT_F_EMPTY_PATH)
}

// unpublishReferences ends the publication at the closing of the vault.
func (v *Vaults) unpublishReferences(person string) error {
	if v.ReferenceMounts == "" {
		return nil
	}
	path := filepath.Join(v.ReferenceMounts, person)
	if mounted, err := v.Mounted(path); err != nil {
		return err
	} else if mounted {
		if err := v.Unmount(path); err != nil {
			return err
		}
	}
	if err := unix.Rmdir(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
