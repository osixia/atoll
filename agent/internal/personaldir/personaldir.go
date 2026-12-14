// Package personaldir keeps the settings of a person that osixia-atoll-agent holds
// in their space (ARCHITECTURE.md 2.1, « Réglages gardés par osixia-atoll-agent »):
// a folder of its own in their vault, or in their space in clear without
// one. The person can change that folder: root writes there by a descriptor
// opened without following any link, never by a path, and reads strictly
// what it finds, small regular files of the account alone.
package personaldir

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// Name is the folder of osixia-atoll-agent in the space of a person.
const Name = ".osixia-atoll-agent"

// ErrClosed refuses a change while no space of the person is open: before
// their vault opens, the settings are those of the computer.
var ErrClosed = errors.New("Ouvrez d’abord votre espace avec votre code de déverrouillage.")

// ErrPaused keeps all settings in memory but refuses filesystem access while
// preparing the vault's suspension. It must not be mistaken for a missing file.
var ErrPaused = errors.New("Cet ordinateur est verrouillé. Déverrouillez-le avant de continuer.")

// Files reads and keeps the files of the settings of the person open.
type Files interface {
	// Read reads the file name, max bytes at most; fs.ErrNotExist when it
	// is not there, or no space is open.
	Read(name string, max int64) ([]byte, error)
	// Write keeps data as name, whole or not at all.
	Write(name string, data []byte) error
}

// Closed is no space open: nothing to read, nothing kept.
type Closed struct{}

func (Closed) Read(string, int64) ([]byte, error) { return nil, fs.ErrNotExist }
func (Closed) Write(string, []byte) error         { return ErrClosed }

// Dir is the folder of osixia-atoll-agent in a space, held by its descriptor.
type Dir struct {
	mu     sync.Mutex
	f      *os.File
	uid    int
	paused bool
}

// noLinks opens path with no link anywhere on it.
func noLinks(dirfd int, path string, flags uint64) (int, error) {
	return unix.Openat2(dirfd, path, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
}

// Open opens, making it if missing, the folder of osixia-atoll-agent in the space at
// space, which must be a directory of the account uid reached without any
// link. The folder and its files are osixia-atoll-agent's alone (root, 0700 and
// 0600): the session, the interface included, neither reads nor changes
// them; it may only remove the folder from its space, the settings going
// back to their defaults and the sealed ones missed (Sealer).
func Open(space string, uid int) (*Dir, error) {
	if !filepath.IsAbs(space) {
		return nil, errors.New("personaldir: relative space")
	}
	base, err := noLinks(unix.AT_FDCWD, space, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer unix.Close(base)
	if err := owned(base, uid, true); err != nil {
		return nil, err
	}
	if err := unix.Mkdirat(base, Name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	fd, err := noLinks(base, Name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, err
	}
	// Made before as the account's (before 25 November 2026): taken back.
	if int(st.Uid) != self() {
		if err := owned(fd, uid, true); err != nil {
			unix.Close(fd)
			return nil, err
		}
		if err := unix.Fchown(fd, self(), self()); err != nil {
			unix.Close(fd)
			return nil, err
		}
	}
	if err := unix.Fchmod(fd, 0o700); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &Dir{f: os.NewFile(uintptr(fd), Name), uid: uid}, nil
}

// self is the user osixia-atoll-agent runs as, root; another in the tests.
func self() int { return os.Geteuid() }

// owned refuses fd unless it is osixia-atoll-agent's, or of the account uid (a
// file written before 25 November 2026, taken back at its next write), a
// directory or a regular file as wanted.
func owned(fd, uid int, dir bool) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	kind := st.Mode & unix.S_IFMT
	switch {
	case dir && kind != unix.S_IFDIR, !dir && kind != unix.S_IFREG:
		return errors.New("personaldir: not the kind expected")
	case int(st.Uid) != uid && int(st.Uid) != self():
		return errors.New("personaldir: of another account")
	case !dir && st.Nlink != 1:
		return errors.New("personaldir: a file with other names")
	}
	return nil
}

// Close lets the folder go, when the space closes.
func (d *Dir) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.f.Close()
}

// SetPaused waits for any current read or write before closing access. Resuming
// changes only the gate; it does not reread or replace the person's settings.
func (d *Dir) SetPaused(paused bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.paused = paused
}

func validName(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name && name[0] != '.'
}

func (d *Dir) Read(name string, max int64) ([]byte, error) {
	if !validName(name) {
		return nil, errors.New("personaldir: invalid name")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.paused {
		return nil, ErrPaused
	}
	fd, err := noLinks(int(d.f.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK)
	if errors.Is(err, unix.ENOENT) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if err := owned(fd, d.uid, false); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errors.New("personaldir: file too large")
	}
	return data, nil
}

func (d *Dir) Write(name string, data []byte) error {
	if !validName(name) {
		return errors.New("personaldir: invalid name")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.paused {
		return ErrPaused
	}
	dir := int(d.f.Fd())
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	partial := "." + name + "-" + hex.EncodeToString(b)
	fd, err := unix.Openat(dir, partial, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), partial)
	done := false
	defer func() {
		f.Close()
		if !done {
			_ = unix.Unlinkat(dir, partial, 0)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := unix.Renameat(dir, partial, dir, name); err != nil {
		return err
	}
	done = true
	return d.f.Sync()
}

// OpenReadOnly opens an existing protected directory without creating it,
// changing ownership or modes. In particular it works in a recovery mount.
func OpenReadOnly(space string, uid int) (*Dir, error) {
	if !filepath.IsAbs(space) {
		return nil, errors.New("personaldir: relative space")
	}
	base, err := noLinks(unix.AT_FDCWD, space, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer unix.Close(base)
	if err := owned(base, uid, true); err != nil {
		return nil, err
	}
	fd, err := noLinks(base, Name, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if st.Uid != uint32(self()) || st.Mode&0777 != 0700 {
		unix.Close(fd)
		return nil, errors.New("personaldir: unprotected directory")
	}
	return &Dir{f: os.NewFile(uintptr(fd), Name), uid: uid}, nil
}

// CopyTo copies a bounded set of our private files, never a session path.
// The source stays intact on every error. Files are read by strict descriptors.
func (d *Dir) CopyTo(next *Dir) error {
	entries, err := d.entries()
	if err != nil {
		return err
	}
	for _, e := range entries {
		data, err := d.Read(e.Name(), 1<<20)
		if err != nil {
			return err
		}
		if err := next.Write(e.Name(), data); err != nil {
			return err
		}
	}
	return nil
}

// Keep the directory descriptor and its enumeration inside mu too: otherwise
// CopyTo could continue reading the filesystem after SetPaused returned.
func (d *Dir) entries() ([]os.DirEntry, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.paused {
		return nil, ErrPaused
	}
	fd, err := noLinks(int(d.f.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), Name)
	defer f.Close()
	entries, err := f.ReadDir(129)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > 128 {
		return nil, errors.New("personaldir: too many private files")
	}
	return entries, nil
}

// Retire empties the folder of osixia-atoll-agent in the space in clear at
// space once the vault of the person is open (ARCHITECTURE.md 2.1): each of
// its files that next, the folder of the vault, lacks is carried there
// first, the vault's own kept; then, every one carried, the files are
// removed, the directories of the managed islets already carried (empty)
// too, and the folder once empty. What is left (an islet not carried yet)
// waits for the next time. Everything by descriptors, no link followed: a
// link put there is removed, never its target. Nothing is removed while a
// file could not be carried.
func Retire(space string, uid int, next *Dir) error {
	if !filepath.IsAbs(space) {
		return errors.New("personaldir: relative space")
	}
	base, err := noLinks(unix.AT_FDCWD, space, unix.O_RDONLY|unix.O_DIRECTORY)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(base)
	if err := owned(base, uid, true); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(base, Name, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return nil
	} else if err != nil {
		return err
	}
	old, err := OpenReadOnly(space, uid)
	if err != nil {
		return err
	}
	defer old.Close()
	entries, err := old.entries()
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !validName(e.Name()) {
			continue
		}
		if _, err := next.Read(e.Name(), 1<<20); !errors.Is(err, fs.ErrNotExist) {
			if err != nil {
				return err
			}
			continue
		}
		data, err := old.Read(e.Name(), 1<<20)
		if err != nil {
			return err
		}
		if err := next.Write(e.Name(), data); err != nil {
			return err
		}
	}
	old.mu.Lock()
	defer old.mu.Unlock()
	dir := int(old.f.Fd())
	for _, e := range entries {
		if e.IsDir() {
			if e.Name() == "islets" {
				if err := removeEmptyIslets(dir); err != nil {
					return err
				}
			}
			if err := unix.Unlinkat(dir, e.Name(), unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOTEMPTY) && !errors.Is(err, unix.ENOENT) {
				return err
			}
			continue
		}
		if err := unix.Unlinkat(dir, e.Name(), 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	if err := unix.Fsync(dir); err != nil {
		return err
	}
	if err := unix.Unlinkat(base, Name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOTEMPTY) && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return unix.Fsync(base)
}

// removeEmptyIslets removes, in the folder dir, the directories of the
// managed islets that their carry emptied; the others stay.
func removeEmptyIslets(dir int) error {
	fd, err := noLinks(dir, "islets", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "islets")
	defer f.Close()
	names, err := f.Readdirnames(1025)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	for _, name := range names {
		if err := unix.Unlinkat(fd, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOTEMPTY) && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR) {
			return err
		}
	}
	return nil
}
