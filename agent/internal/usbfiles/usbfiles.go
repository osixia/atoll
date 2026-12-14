// Package usbfiles lists and reads the files of the keys plugged in
// (ARCHITECTURE.md 11.6.1, « Fichiers »), wherever the side that holds the
// USB runs it: in the USB VM, or in osixia-atoll-agent when the computer holds the
// USB. A partition is mounted read-only, without devices, set-user-ID nor
// execution, for a listing or a reading only, and what is read stays
// inside it.
package usbfiles

import (
	"errors"
	"io"
	"io/fs"
	"log"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// Bounds of a listing: a key holds many files, the person looks for a few.
const (
	maxFiles   = 256
	maxVisited = 20000
	maxDepth   = 4
	maxPath    = 255
)

// FileSystems are tried in turn on a partition: those of keys and disks.
var FileSystems = []struct{ Name, Options string }{
	{"vfat", "iocharset=utf8,shortname=mixed"},
	{"exfat", "iocharset=utf8"},
	{"ntfs3", "iocharset=utf8"},
	// The NTFS driver of Linux 7.3 and later, in place of ntfs3.
	{"ntfs", "iocharset=utf8"},
	{"ext4", "noload"},
	{"iso9660", ""},
}

// Store reads the keys of one side, one listing or reading at a time.
type Store struct {
	// Block is sysfs, its block, and Dev the devices; Mounts the folder
	// where partitions are mounted.
	Block, Dev, Mounts string
	// Skip tells a disk not to touch, as one the computer uses; nil for
	// none.
	Skip func(disk string) bool
	// Wake starts again the disks that report no medium; nil for none.
	Wake func()
	// Run runs f where the mounts are made and seen, such as the thread
	// of a mount namespace; nil runs it in place.
	Run func(f func())

	mu   sync.Mutex
	kept struct {
		busID, path string
		f           *os.File
		close       func()
		timer       *time.Timer
	}
}

// keptFor is how long a file read by parts stays open and its partition
// mounted after its last part: mounting at each of the thousands of parts of
// a large file would take longer than reading it.
const keptFor = 10 * time.Second

func (s *Store) run(f func()) {
	if s.Run == nil {
		f()
		return
	}
	s.Run(f)
}

func (s *Store) wake() {
	if s.Wake != nil {
		s.Wake()
	}
}

// Partition is a partition of a storage device, or the whole device without
// partition table, with the USB device it belongs to.
type Partition struct{ BusID, Name string }

// Partitions lists the partitions of the USB storage devices. A device
// given to an environment is not among them: it left its driver.
func (s *Store) Partitions() []Partition {
	disks, _ := filepath.Glob(filepath.Join(s.Block, "sd*"))
	var list []Partition
	for _, disk := range disks {
		name := filepath.Base(disk)
		if s.Skip != nil && s.Skip(name) {
			continue
		}
		target, err := filepath.EvalSymlinks(disk)
		if err != nil {
			continue
		}
		busID := ""
		for _, part := range strings.Split(target, "/") {
			if usbvm.ValidBusID(part) {
				busID = part
			}
		}
		if busID == "" {
			continue
		}
		parts, _ := filepath.Glob(filepath.Join(disk, name+"*"))
		if len(parts) == 0 {
			list = append(list, Partition{busID, name})
		}
		for _, p := range parts {
			list = append(list, Partition{busID, filepath.Base(p)})
		}
	}
	return list
}

// mount mounts p read-only, without devices, set-user-ID nor execution, and
// returns its directory and how to unmount it.
func (s *Store) mount(p Partition) (string, func(), error) {
	dir := filepath.Join(s.Mounts, p.Name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", nil, err
	}
	flags := uintptr(syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC | syscall.MS_NOATIME)
	var errs []error
	for _, f := range FileSystems {
		err := syscall.Mount(filepath.Join(s.Dev, p.Name), dir, f.Name, flags, f.Options)
		if err == nil {
			return dir, func() { _ = syscall.Unmount(dir, syscall.MNT_DETACH) }, nil
		}
		errs = append(errs, err)
	}
	return "", nil, errors.Join(errs...)
}

// Exclusive runs f alone, with no file kept open: to write on a key. f runs
// where the mounts are made.
func (s *Store) Exclusive(f func()) {
	s.run(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.closeKept()
		f()
	})
}

// List lists the files whose name ends with one of the extensions asked
// for, on every partition, as deep as maxDepth, without hidden files nor
// links.
func (s *Store) List(r *usbvmv1.ListFiles) *usbvmv1.FileList {
	var list *usbvmv1.FileList
	s.Exclusive(func() { list = s.list(r) })
	return list
}

func (s *Store) list(r *usbvmv1.ListFiles) *usbvmv1.FileList {
	s.wake()
	list := &usbvmv1.FileList{Done: true}
	visited := 0
	// A device is unreadable while none of its partitions mounts.
	devices, readable := map[string]bool{}, map[string]bool{}
	for _, p := range s.Partitions() {
		devices[p.BusID] = true
		dir, unmount, err := s.mount(p)
		if err != nil {
			log.Printf("files: %s: %v", p.Name, err)
			continue
		}
		readable[p.BusID] = true
		_ = filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
			visited++
			if err != nil || visited > maxVisited || len(list.Files) >= maxFiles {
				return fs.SkipDir
			}
			rel, _ := filepath.Rel(dir, name)
			if rel == "." {
				return nil
			}
			if strings.HasPrefix(d.Name(), ".") {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if strings.Count(rel, "/") >= maxDepth-1 {
					return fs.SkipDir
				}
				return nil
			}
			full := p.Name + "/" + filepath.ToSlash(rel)
			if !d.Type().IsRegular() || len(full) > maxPath || !utf8.ValidString(full) ||
				!slices.ContainsFunc(r.Extensions, func(e string) bool { return strings.HasSuffix(strings.ToLower(d.Name()), e) }) {
				return nil
			}
			info, err := d.Info()
			if err != nil || uint64(info.Size()) > r.MaxSize {
				return nil
			}
			list.Files = append(list.Files, &usbvmv1.File{BusId: p.BusID, Path: full, Size: uint64(info.Size())})
			return nil
		})
		unmount()
	}
	for busID := range devices {
		if !readable[busID] {
			list.Unreadable = append(list.Unreadable, busID)
		}
	}
	slices.Sort(list.Unreadable)
	return list
}

// Read reads a file of List, confined to its partition: whole, or a part
// with r.Length.
func (s *Store) Read(r *usbvmv1.ReadFile) *usbvmv1.FileContent {
	var data []byte
	var err error
	s.run(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.Length > 0 {
			data, err = s.readPart(r)
		} else {
			s.closeKept()
			data, err = s.read(r)
		}
	})
	if err != nil {
		log.Printf("files: %s: %v", r.Path, err)
		return &usbvmv1.FileContent{Error: err.Error()}
	}
	return &usbvmv1.FileContent{Data: data}
}

// closeKept closes the file read by parts and unmounts its partition. The
// caller holds s.mu, where the mounts are made.
func (s *Store) closeKept() {
	if s.kept.f == nil {
		return
	}
	s.kept.timer.Stop()
	s.kept.close()
	s.kept.f, s.kept.close, s.kept.timer = nil, nil, nil
}

// readPart reads a part of a file, short at its end, from the file kept open
// when it is the same. The caller holds s.mu.
func (s *Store) readPart(r *usbvmv1.ReadFile) ([]byte, error) {
	if r.Length > usbvm.MaxFile-1024 || r.Offset > math.MaxInt64 {
		return nil, errors.New("invalid part")
	}
	if s.kept.f == nil || s.kept.busID != r.BusId || s.kept.path != r.Path {
		s.closeKept()
		f, closeAll, err := s.open(r)
		if err != nil {
			return nil, err
		}
		s.kept.busID, s.kept.path, s.kept.f, s.kept.close = r.BusId, r.Path, f, closeAll
		s.kept.timer = time.AfterFunc(keptFor, func() {
			s.run(func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				s.closeKept()
			})
		})
	}
	s.kept.timer.Reset(keptFor)
	data := make([]byte, r.Length)
	n, err := s.kept.f.ReadAt(data, int64(r.Offset))
	if err != nil && err != io.EOF {
		s.closeKept()
		return nil, err
	}
	return data[:n], nil
}

func (s *Store) read(r *usbvmv1.ReadFile) ([]byte, error) {
	if r.MaxSize > usbvm.MaxFile-1024 {
		return nil, errors.New("invalid path")
	}
	f, closeAll, err := s.open(r)
	if err != nil {
		return nil, err
	}
	defer closeAll()
	data, err := io.ReadAll(io.LimitReader(f, int64(r.MaxSize)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(data)) > r.MaxSize {
		return nil, errors.New("too large")
	}
	return data, nil
}

// open opens a file of List, confined to its partition, which stays mounted
// until the function returned is called.
func (s *Store) open(r *usbvmv1.ReadFile) (*os.File, func(), error) {
	name, rel, ok := strings.Cut(r.Path, "/")
	if !ok || path.Clean(rel) != rel || rel == "." || strings.HasPrefix(rel, "../") {
		return nil, nil, errors.New("invalid path")
	}
	s.wake()
	parts := s.Partitions()
	i := slices.IndexFunc(parts, func(p Partition) bool { return p.Name == name && p.BusID == r.BusId })
	if i < 0 {
		return nil, nil, errors.New("no such partition")
	}
	dir, unmount, err := s.mount(parts[i])
	if err != nil {
		return nil, nil, err
	}
	// The root keeps the file inside the partition, links included.
	root, err := os.OpenRoot(dir)
	if err != nil {
		unmount()
		return nil, nil, err
	}
	defer root.Close()
	info, err := root.Lstat(rel)
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	var f *os.File
	if err == nil {
		f, err = root.Open(rel)
	}
	if err != nil {
		unmount()
		return nil, nil, err
	}
	return f, func() {
		f.Close()
		unmount()
	}, nil
}
