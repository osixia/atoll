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
	"github.com/osixia/atoll/contracts/installmedia"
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

// ISOMembers resolves update files inside one open image in the USB VM.
type ISOMembers interface {
	Member(name string) (*io.SectionReader, error)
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
	// Only the USB VM supplies a reader for files inside an ISO.
	OpenISO func(io.ReaderAt) (ISOMembers, error)

	// UpdateWrites is enabled only in the USB VM.
	UpdateWrites bool
	update       *updateWrite
	transferred  map[string]int
	mu           sync.Mutex
	kept         struct {
		busID, partition, path string
		root                   *os.Root
		iso                    ISOMembers
		f                      *os.File
		close                  func()
		timer                  *time.Timer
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

// Exclusive runs f alone, with no read kept open. A pending update owns
// its mount until it is published, fails or times out. f runs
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
	updates := slices.Contains(r.Extensions, installmedia.ManifestName)
	// A device is unreadable while none of its partitions mounts.
	devices, readable := map[string]bool{}, map[string]bool{}
	for _, p := range s.Partitions() {
		if s.busy(p) {
			continue
		}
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
				// A full repository at the root of a key sorts before
				// uki/ and would exhaust the visit budget by itself.
				if strings.Count(rel, "/") >= maxDepth-1 ||
					(updates && strings.HasSuffix("/"+rel, "/"+installmedia.RepoDir+"/objects")) {
					return fs.SkipDir
				}
				return nil
			}
			full := p.Name + "/" + filepath.ToSlash(rel)
			if !d.Type().IsRegular() || len(full) > maxPath || !utf8.ValidString(full) || !usbvm.PrintablePath(full) ||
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
		partition, _, _ := strings.Cut(r.Path, "/")
		if s.busy(Partition{r.BusId, partition}) {
			err = errUpdate
			return
		}
		if r.IsoMember != "" && (s.OpenISO == nil || r.Length == 0 || !strings.EqualFold(path.Ext(r.Path), ".iso") || !usbvm.ValidUpdateMember(r.IsoMember)) {
			err = errors.New("invalid ISO request")
			return
		}
		if r.Length > 0 {
			data, err = s.readPart(r)
			if err != nil {
				s.closeKept()
			}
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
	k := &s.kept
	if k.root == nil {
		return
	}
	k.timer.Stop()
	if k.f != nil {
		k.f.Close()
	}
	k.close()
	k.root, k.iso, k.f, k.close, k.timer = nil, nil, nil, nil, nil
}

// readPart keeps the mount while the agent asks for successive files of
// the same partition. The ISO index belongs to the open file alone.
func (s *Store) readPart(r *usbvmv1.ReadFile) ([]byte, error) {
	if r.Length > usbvm.MaxFile-1024 || r.Offset > math.MaxInt64 || usbvm.CheckFile(r.BusId, r.Path) != nil {
		return nil, errors.New("invalid part")
	}
	k := &s.kept
	partition, rel, _ := strings.Cut(r.Path, "/")
	if k.root == nil || k.busID != r.BusId || k.partition != partition {
		s.closeKept()
		root, closeAll, err := s.openPartition(r.BusId, partition)
		if err != nil {
			return nil, err
		}
		k.busID, k.partition, k.root, k.close = r.BusId, partition, root, closeAll
		k.timer = time.AfterFunc(keptFor, func() {
			s.run(func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				if k.root == root {
					s.closeKept()
				}
			})
		})
	}
	k.timer.Reset(keptFor)
	if k.f == nil || k.path != r.Path {
		if k.f != nil {
			k.f.Close()
			k.f, k.iso = nil, nil
		}
		f, err := openFile(k.root, rel)
		if err != nil {
			return nil, err
		}
		k.path, k.f = r.Path, f
	}
	var file io.ReaderAt = k.f
	length := int64(r.Length)
	if r.IsoMember != "" {
		if k.iso == nil {
			iso, err := s.OpenISO(k.f)
			if err != nil {
				return nil, err
			}
			k.iso = iso
		}
		part, err := k.iso.Member(r.IsoMember)
		if err != nil {
			return nil, err
		}
		if r.Offset >= uint64(part.Size()) {
			return nil, nil
		}
		file = part
		length = min(length, part.Size()-int64(r.Offset))
	}
	data := make([]byte, length)
	n, err := file.ReadAt(data, int64(r.Offset))
	if err != nil && err != io.EOF {
		return nil, err
	}
	if r.IsoMember != "" && n < len(data) {
		return nil, io.ErrUnexpectedEOF
	}
	return data[:n], nil
}

func (s *Store) read(r *usbvmv1.ReadFile) ([]byte, error) {
	if r.MaxSize > usbvm.MaxFile-1024 || r.Offset != 0 || usbvm.CheckFile(r.BusId, r.Path) != nil {
		return nil, errors.New("invalid path")
	}
	partition, rel, _ := strings.Cut(r.Path, "/")
	root, closeAll, err := s.openPartition(r.BusId, partition)
	if err != nil {
		return nil, err
	}
	defer closeAll()
	f, err := openFile(root, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(r.MaxSize)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(data)) > r.MaxSize {
		return nil, errors.New("too large")
	}
	return data, nil
}

func (s *Store) openPartition(busID, name string) (*os.Root, func(), error) {
	s.wake()
	parts := s.Partitions()
	i := slices.IndexFunc(parts, func(p Partition) bool { return p.Name == name && p.BusID == busID })
	if i < 0 {
		return nil, nil, errors.New("no such partition")
	}
	dir, unmount, err := s.mount(parts[i])
	if err != nil {
		return nil, nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		unmount()
		return nil, nil, err
	}
	return root, func() {
		root.Close()
		unmount()
	}, nil
}

// The root keeps the file inside the partition, links included.
func openFile(root *os.Root, rel string) (*os.File, error) {
	info, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return root.Open(rel)
}
