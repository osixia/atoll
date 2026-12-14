package personaldir

import (
	"errors"

	"golang.org/x/sys/unix"
)

// RemoveIsletStorage removes the directory of a removed islet, which its own
// account has emptied first: root never walks what the islet could change.
// A directory already gone is not an error.
func (d *Dir) RemoveIsletStorage(id string, uid, gid int) error {
	if !isletStorageID.MatchString(id) || uid <= 0 || gid <= 0 || uid == d.uid || uid == self() {
		return errors.New("personaldir: invalid islet identity")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	parent, err := noLinks(int(d.f.Fd()), "islets", unix.O_RDONLY|unix.O_DIRECTORY)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	if err := privateDirectory(parent, self(), -1); err != nil {
		return err
	}
	fd, err := noLinks(parent, id, unix.O_RDONLY|unix.O_DIRECTORY)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	err = privateDirectory(fd, uid, gid)
	unix.Close(fd)
	if err != nil {
		return err
	}
	if err := unix.Unlinkat(parent, id, unix.AT_REMOVEDIR); err != nil {
		return err
	}
	return unix.Fsync(parent)
}
