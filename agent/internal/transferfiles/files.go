// Package transferfiles reads an authorized person's files without following
// links, and stages untrusted imports without ever writing outside that tree.
package transferfiles

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/osixia/atoll/contracts/portable"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

const MaxFiles = portable.MaxFiles
const MaxBytes = portable.MaxBytes

var ErrInvalid = portable.ErrInvalid

type File = portable.File

var ValidPath = portable.ValidPath
var Validate = portable.Validate

type Tree struct {
	root *os.File
	uid  uint32
	// trusted are the files that may also belong to root (TrustRoot).
	trusted map[string]bool
}

// Open holds a descriptor obtained with openat2: no component can redirect
// root into the system or another person's files, even during a rename.
func Open(where string, uid int) (*Tree, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, where, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), where)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != uint32(uid) {
		f.Close()
		return nil, ErrInvalid
	}
	return &Tree{root: f, uid: uint32(uid)}, nil
}

// Under is Open for a directory already opened and checked by its caller. It
// takes over dir, closed with the tree or on refusal.
func Under(dir *os.File, uid int) (*Tree, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(uid) {
		dir.Close()
		return nil, ErrInvalid
	}
	return &Tree{root: dir, uid: uint32(uid)}, nil
}

// TrustRoot accepts the file name of the tree when root owns it too, as a
// system service may have left it; every other check stays.
func (t *Tree) TrustRoot(name string) {
	if t.trusted == nil {
		t.trusted = map[string]bool{}
	}
	t.trusted[name] = true
}

func (t *Tree) owned(name string, uid uint32, dir bool) bool {
	return uid == t.uid || uid == 0 && !dir && t.trusted[name]
}
func (t *Tree) Close() error { return t.root.Close() }
func (t *Tree) open(name string, dir bool) (*os.File, error) {
	if name != "." && !ValidPath(name) {
		return nil, ErrInvalid
	}
	flags := uint64(unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK)
	if dir {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Openat2(int(t.root.Fd()), name, &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, err
	}
	if !t.owned(name, st.Uid, dir) || !dir && (st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1) {
		f.Close()
		return nil, ErrInvalid
	}
	return f, nil
}
func (t *Tree) Read(name string) (*os.File, error) { return t.open(name, false) }

// Scan visits only the selected paths. Excluded trees are never opened or
// hashed. Special files, links and hard links are refused, never dereferenced.
func (t *Tree) Scan(ctx context.Context, include func(string, bool) bool) ([]File, error) {
	var files []File
	var total int64
	directories := 0
	ranges := 0
	var walk func(string, int) error
	walk = func(parent string, depth int) error {
		if depth > 32 || directories > MaxFiles {
			return ErrInvalid
		}
		directories++
		f, err := t.open(parent, true)
		if err != nil {
			return err
		}
		defer f.Close()
		for {
			entries, err := f.ReadDir(128)
			if err != nil && err != io.EOF {
				return err
			}
			for _, e := range entries {
				if err := ctx.Err(); err != nil {
					return err
				}
				name := e.Name()
				if parent != "." {
					name = parent + "/" + name
				}
				if !include(name, e.IsDir()) {
					continue
				}
				if !ValidPath(name) {
					return ErrInvalid
				}
				if e.IsDir() {
					if err := walk(name, depth+1); err != nil {
						return err
					}
					continue
				}
				if !e.Type().IsRegular() {
					return ErrInvalid
				}
				input, err := t.Read(name)
				if err != nil {
					return err
				}
				info, err := input.Stat()
				if err != nil {
					input.Close()
					return err
				}
				if info.Size() > MaxBytes || info.Size() < 0 || len(files) >= MaxFiles {
					input.Close()
					return ErrInvalid
				}
				description := File{Path: name, Size: info.Size()}
				if extents, ok := sparseRanges(input, info.Size()); ok {
					ranges += len(extents)
					if ranges > 4*portable.MaxRanges {
						input.Close()
						return ErrInvalid
					}
					description.Sparse, description.Extents = true, extents
				}
				h := sha256.New()
				n, err := io.Copy(h, &boundedReader{ctx: ctx, r: description.Reader(input)})
				input.Close()
				if err != nil {
					return err
				}
				if n != description.StoredSize() {
					return errors.New("Un fichier a changé pendant la préparation de l’export.")
				}
				total += description.Size
				if total > MaxBytes {
					return ErrInvalid
				}
				description.Print = hex.EncodeToString(h.Sum(nil))
				files = append(files, description)
			}
			if err == io.EOF {
				return nil
			}
		}
	}
	if err := walk(".", 0); err != nil {
		return nil, err
	}
	slices.SortFunc(files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	return files, Validate(files)
}

type boundedReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *boundedReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Stage is a directory of root alone. The caller decrypts into its files,
// validates every digest and fsyncs them before Publish makes them readable.

type Stage struct {
	root, parent     *os.File
	parentName, name string
	files            []File
	published        bool
}

func NewStage(parent string) (*Stage, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, parent, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	p := os.NewFile(uintptr(fd), parent)
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		p.Close()
		return nil, err
	}
	name := ".transfer-" + hex.EncodeToString(raw)
	if err := unix.Mkdirat(fd, name, 0700); err != nil {
		p.Close()
		return nil, err
	}
	root, err := unix.Openat2(fd, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		unix.Unlinkat(fd, name, unix.AT_REMOVEDIR)
		p.Close()
		return nil, err
	}
	return &Stage{root: os.NewFile(uintptr(root), name), parent: p, parentName: parent, name: name}, nil
}
func (s *Stage) Path() string { return fmt.Sprintf("/proc/self/fd/%d", s.root.Fd()) }
func (s *Stage) Close() {
	if !s.published {
		_ = os.RemoveAll(fmt.Sprintf("/proc/self/fd/%d/%s", s.parent.Fd(), s.name))
	}
	s.root.Close()
	s.parent.Close()
}
func (s *Stage) Create(file File) (*os.File, error) {
	if err := Validate([]File{file}); err != nil {
		return nil, err
	}
	parent := path.Dir(file.Path)
	at := int(s.root.Fd())
	owned := -1
	defer func() {
		if owned >= 0 {
			unix.Close(owned)
		}
	}()
	if parent != "." {
		for _, part := range strings.Split(parent, "/") {
			if err := unix.Mkdirat(at, part, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
				return nil, err
			}
			fd, err := unix.Openat2(at, part, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
			if err != nil {
				return nil, err
			}
			if owned >= 0 {
				unix.Close(owned)
			}
			owned = fd
			at = fd
		}
	}
	fd, err := unix.Openat(at, path.Base(file.Path), unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	s.files = append(s.files, file)
	return os.NewFile(uintptr(fd), s.Path()+"/"+file.Path), nil
}
func (s *Stage) Publish(destination string, uid, gid int) error {
	if err := Validate(s.files); err != nil {
		return err
	}
	if filepath.Dir(destination) != s.parentName || !ValidPath(filepath.Base(destination)) {
		return ErrInvalid
	}
	// A root-only directory remains above every file until the very end.
	// Walk and chown through descriptors: its owner may rename the parent,
	// but can never redirect a privileged write through a replacement path.
	var durable func(*os.File, int) error
	durable = func(dir *os.File, depth int) error {
		if depth > 32 {
			return ErrInvalid
		}
		for {
			entries, err := dir.ReadDir(128)
			if err != nil && err != io.EOF {
				return err
			}
			for _, e := range entries {
				flags := uint64(unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC)
				if e.IsDir() {
					flags |= unix.O_DIRECTORY
				}
				fd, err := unix.Openat2(int(dir.Fd()), e.Name(), &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
				if err != nil {
					return err
				}
				child := os.NewFile(uintptr(fd), e.Name())
				err = func() error {
					defer child.Close()
					info, err := child.Stat()
					if err != nil {
						return err
					}
					if info.IsDir() {
						if err := durable(child, depth+1); err != nil {
							return err
						}
					} else if !info.Mode().IsRegular() {
						return ErrInvalid
					}
					if err := child.Sync(); err != nil {
						return err
					}
					return child.Chown(uid, gid)
				}()
				if err != nil {
					return err
				}
			}
			if err == io.EOF {
				break
			}
		}
		return dir.Sync()
	}
	if err := durable(s.root, 0); err != nil {
		return err
	}
	name := filepath.Base(destination)
	if err := unix.Renameat2(int(s.parent.Fd()), s.name, int(s.parent.Fd()), name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	s.name = name
	if err := s.parent.Sync(); err != nil {
		return err
	}
	if err := s.root.Chown(uid, gid); err != nil {
		return err
	}
	s.published = true
	return s.root.Sync()
}

func sparseRanges(f *os.File, size int64) ([]portable.Range, bool) {
	if size == 0 {
		return nil, false
	}
	var ranges []portable.Range
	for offset := int64(0); offset < size; {
		start, err := unix.Seek(int(f.Fd()), offset, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) {
			break
		}
		if err != nil || start < offset || start >= size {
			return nil, false
		}
		end, err := unix.Seek(int(f.Fd()), start, unix.SEEK_HOLE)
		if err != nil || end <= start || end > size {
			return nil, false
		}
		ranges = append(ranges, portable.Range{Offset: start, Length: end - start})
		if len(ranges) > portable.MaxRanges {
			return nil, false
		}
		offset = end
	}
	if len(ranges) == 1 && ranges[0].Offset == 0 && ranges[0].Length == size {
		return nil, false
	}
	return ranges, true
}
