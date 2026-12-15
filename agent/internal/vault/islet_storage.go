package vault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"golang.org/x/sys/unix"
)

var storageID = regexp.MustCompile(`^` + agentipc.IsletIDPattern + `$`)

func (v *Vaults) isletStorage(ctx context.Context, r *vaultv1.Request, w who) error {
	s := r.GetManagedStorage()
	if s == nil || !storageID.MatchString(s.Id) || s.Uid == 0 || s.Uid == w.uid ||
		s.Uid >= 1<<31 || s.Gid == 0 || s.Gid >= 1<<31 {
		return errors.New("invalid managed islet storage")
	}
	if v.IsletMounts == "" {
		return errors.New("managed islet storage is unavailable")
	}
	release, err := v.lockIsletStorage(ctx, w.person)
	if err != nil {
		return err
	}
	defer release()
	parent := filepath.Join(v.IsletMounts, w.person)
	path := filepath.Join(parent, s.Id)
	if r.Operation == vaultv1.Operation_OPERATION_UNPUBLISH_ISLET_STORAGE {
		return v.unpublishIslet(path)
	}
	if r.Operation == vaultv1.Operation_OPERATION_REMOVE_ISLET_STORAGE {
		if err := v.unpublishIslet(path); err != nil {
			return err
		}
	}
	exists, open, err := v.state(w)
	if err != nil {
		return err
	}
	space := v.space(w.person)
	if !open {
		if exists {
			return personaldir.ErrClosed
		}
		space = filepath.Join(agentipc.People, strconv.FormatUint(uint64(w.uid), 10), w.person)
	}
	d, err := personaldir.Open(space, int(w.uid))
	if err != nil {
		return err
	}
	defer d.Close()
	if r.Operation == vaultv1.Operation_OPERATION_REMOVE_ISLET_STORAGE {
		return d.RemoveIsletStorage(s.Id, int(s.Uid), int(s.Gid))
	}
	source, err := d.OpenIsletStorage(s.Id, int(s.Uid), int(s.Gid))
	if err != nil {
		return err
	}
	defer source.Close()
	if err := v.rootDir(parent, 0711); err != nil {
		return err
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, parent, &unix.OpenHow{
		Flags:   unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return err
	}
	target := os.NewFile(uintptr(fd), parent)
	defer target.Close()
	if mounted, err := v.Mounted(path); err != nil {
		return err
	} else if mounted {
		expected, err := source.Stat()
		if err != nil {
			return err
		}
		found, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !os.SameFile(expected, found) {
			return errors.New("another islet storage is already mounted")
		}
		return nil
	}
	return personaldir.PublishIsletStorage(source, target, s.Id)
}

func (v *Vaults) unpublishIslet(path string) error {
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

func (v *Vaults) unpublishPersonIslets(person string) error {
	if v.IsletMounts == "" {
		return nil
	}
	parent := filepath.Join(v.IsletMounts, person)
	entries, err := os.ReadDir(parent)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !storageID.MatchString(entry.Name()) {
			return errors.New("unexpected item in the islet mount directory")
		}
		if err := v.unpublishIslet(filepath.Join(parent, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

// Publication and vault closure run in different socket-activated processes.
// Keep publication out until closure has released the device mapper.
func (v *Vaults) lockIsletStorage(ctx context.Context, person string) (func(), error) {
	if v.IsletMounts == "" {
		return func() {}, nil
	}
	if err := v.rootDir(v.IsletMounts, 0711); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(v.IsletMounts, person+".lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	delay := time.NewTicker(25 * time.Millisecond)
	defer delay.Stop()
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			_ = f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-delay.C:
		}
	}
}
