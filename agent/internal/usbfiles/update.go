package usbfiles

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	"golang.org/x/sys/unix"
)

// One private mount per update, never reopened for a continuation. A key
// that comes back under the same name still has a different disk sequence.
type updateWrite struct {
	p                      Partition
	dir, seqPath, sequence string
	unmount                func() error
	root, folder           int
	file                   *os.File
	member                 string
	offset                 uint64
	timer                  *time.Timer
	expires                time.Time
}

var errUpdate = errors.New("invalid or interrupted update write")

// busy also excludes a mount point reused after a removal.
func (s *Store) busy(p Partition) bool {
	return s.update != nil && (p.BusID == s.update.p.BusID || p.Name == s.update.p.Name)
}

func (s *Store) closeUpdate() error {
	u := s.update
	if u == nil {
		return nil
	}
	s.update = nil
	if u.timer != nil {
		u.timer.Stop()
	}
	if u.file != nil {
		u.file.Close()
	}
	unix.Close(u.folder)
	unix.Close(u.root)
	return u.unmount()
}

func (s *Store) writeUpdate(r *usbvmv1.WriteFile) (string, error) {
	limit := usbvm.UpdateLimit(r.Dir, r.Name)
	if !s.UpdateWrites || !usbvm.ValidBusID(r.BusId) || s.transferred[r.BusId] != 0 || len(r.Data) == 0 || len(r.Data) > usbvm.MaxWrite ||
		r.Offset >= limit || uint64(len(r.Data)) > limit-r.Offset || (r.NewDir && r.Offset != 0) {
		if u := s.update; u != nil && u.p.BusID == r.BusId && u.dir == r.Dir {
			_ = s.closeUpdate()
		}
		return "", errUpdate
	}
	if r.NewDir {
		if s.update != nil {
			return "", errUpdate
		}
		s.wake()
		var errs []error
		for _, p := range s.Partitions() {
			if p.BusID != r.BusId {
				continue
			}
			u, err := s.beginUpdate(p, r.Dir)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			s.update = u
			break
		}
		if s.update == nil {
			return "", errors.Join(append(errs, errUpdate)...)
		}
	}
	u := s.update
	if u == nil || u.p.BusID != r.BusId || u.dir != r.Dir {
		return "", errUpdate
	}
	if !u.expires.IsZero() && !time.Now().Before(u.expires) {
		_ = s.closeUpdate()
		return "", errUpdate
	}
	final := r.Last && r.Name == usbvm.UpdateManifest
	err := u.append(r, final)
	if err != nil || final {
		if err = errors.Join(err, s.closeUpdate()); err != nil {
			return "", err
		}
	} else {
		const idle = 30 * time.Second
		u.expires = time.Now().Add(idle)
		if u.timer == nil {
			u.timer = time.AfterFunc(idle, func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				if s.update == u {
					if left := time.Until(u.expires); left > 0 {
						u.timer.Reset(left)
					} else {
						_ = s.closeUpdate()
					}
				}
			})
		}
	}
	return u.p.Name + "/" + u.dir + "/" + r.Name, nil
}

func (s *Store) beginUpdate(p Partition, dir string) (*updateWrite, error) {
	seqPath := filepath.Join(s.Block, strings.TrimRight(p.Name, "0123456789"), "diskseq")
	seq, err := os.ReadFile(seqPath)
	if err != nil || len(seq) == 0 {
		return nil, errUpdate
	}
	mount, err := s.mountWritable(p)
	if err != nil {
		return nil, err
	}
	u, err := newUpdateWrite(mount, dir)
	if err != nil {
		_ = unmountWritable(mount)
		return nil, err
	}
	u.p, u.seqPath, u.sequence = p, seqPath, string(seq)
	u.unmount = func() error { return unmountWritable(mount) }
	return u, nil
}

const updateDirFlags = unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_RDONLY

func newUpdateWrite(mount, dir string) (*updateWrite, error) {
	root, err := unix.Open(mount, updateDirFlags, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(root, dir, &st, unix.AT_SYMLINK_NOFOLLOW); err != unix.ENOENT {
		unix.Close(root)
		return nil, errUpdate
	}
	if err := unix.Mkdirat(root, partial(dir), 0755); err != nil {
		unix.Close(root)
		return nil, err
	}
	folder, err := unix.Openat(root, partial(dir), updateDirFlags, 0)
	if err != nil {
		unix.Close(root)
		return nil, err
	}
	return &updateWrite{dir: dir, root: root, folder: folder}, nil
}

// Every component is opened relative to its parent, never through links.
// Even the first part of a duplicated member must fail.
func (u *updateWrite) create(name string) (*os.File, error) {
	at := u.folder
	for {
		part, rest, more := strings.Cut(name, "/")
		if !more {
			break
		}
		if err := unix.Mkdirat(at, part, 0755); err != nil && err != unix.EEXIST {
			return nil, err
		}
		child, err := unix.Openat(at, part, updateDirFlags, 0)
		if err != nil {
			return nil, err
		}
		defer unix.Close(child)
		at, name = child, rest
	}
	fd, err := unix.Openat(at, name, unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0644)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (u *updateWrite) present() bool {
	seq, err := os.ReadFile(u.seqPath)
	return err == nil && string(seq) == u.sequence
}

func (u *updateWrite) append(r *usbvmv1.WriteFile, final bool) error {
	if !u.present() || r.Offset != u.offset {
		return errUpdate
	}
	if u.file == nil {
		f, err := u.create(r.Name)
		if err != nil {
			return err
		}
		u.file, u.member = f, r.Name
	}
	if u.member != r.Name {
		return errUpdate
	}
	if _, err := u.file.Write(r.Data); err != nil {
		return err
	}
	u.offset += uint64(len(r.Data))
	if !r.Last {
		return nil
	}
	err := u.file.Close()
	u.file, u.offset = nil, 0
	if err != nil || !final {
		return err
	}
	// Publish only the entire folder, after the manifest and all its data.
	if err := unix.Syncfs(u.root); err != nil {
		return err
	}
	if !u.present() {
		return errUpdate
	}
	if err := unix.Renameat2(u.root, partial(u.dir), u.root, u.dir, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := unix.Syncfs(u.root); err != nil {
		return err
	}
	if !u.present() {
		return errUpdate
	}
	return nil
}

// Transfer excludes an update mount while a device is being redirected or
// lent, including the interval before its driver actually detaches.
func (s *Store) Transfer(bus string) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.update; u != nil && u.p.BusID == bus {
		return nil, errUpdate
	}
	if s.transferred == nil {
		s.transferred = make(map[string]int)
	}
	s.transferred[bus]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.transferred[bus]--
		if s.transferred[bus] == 0 {
			delete(s.transferred, bus)
		}
	}, nil
}
