package usbfiles

import (
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
)

// The files osixia-atoll-agent writes on a key (ARCHITECTURE.md 11.6.1), such as the
// request of a certificate of this computer or an export of its policy: new
// files, never over another nor through a link, on the first partition it
// can write, mounted for the time of a part only, without devices,
// set-user-ID nor execution. A file in parts stays under a hidden name
// until its last part: an export cut short never looks whole. osixia-atoll-agent
// chooses the names and the content; the key gets nothing else.

// writableSystems are the file systems of keys that are written; iso9660
// never, ext4 with its journal.
var writableSystems = []struct{ name, options string }{
	{"vfat", "iocharset=utf8,shortname=mixed"},
	{"exfat", "iocharset=utf8"},
	{"ntfs3", "iocharset=utf8"},
	// The NTFS driver of Linux 7.3 and later, in place of ntfs3.
	{"ntfs", "iocharset=utf8"},
	{"ext4", ""},
}

// partial is the hidden name of a file being written.
func partial(name string) string { return "." + name + ".part" }

// Write writes the part r on its key, alone, where the mounts are made.
func (s *Store) Write(r *usbvmv1.WriteFile) *usbvmv1.FileWritten {
	var p string
	var seq uint64
	var err error
	s.Exclusive(func() {
		if usbvm.UpdateFolder(r.Dir) {
			p, err = s.writeUpdate(r)
		} else {
			p, seq, err = s.write(r, s.writeOn)
		}
	})
	if err != nil {
		log.Printf("files: write %s/%s: %v", r.Dir, r.Name, err)
		return &usbvmv1.FileWritten{Error: err.Error()}
	}
	return &usbvmv1.FileWritten{Path: p, DiskSequence: seq}
}

func (s *Store) write(r *usbvmv1.WriteFile, writeOn func(Partition, *usbvmv1.WriteFile, uint64) (string, error)) (string, uint64, error) {
	if !usbvm.ValidBusID(r.BusId) || !usbvm.ValidWriteName(r.Name) || !usbvm.ValidWriteDir(r.Dir) || r.NewDir && r.Dir == "" ||
		r.NewDir && (r.Offset != 0 || r.Partition != "") || len(r.Data) > usbvm.MaxWrite || r.Offset > usbvm.MaxWritten-uint64(len(r.Data)) || len(r.Data) == 0 && !r.Last ||
		r.ChoosePartition != (r.Partition == "") || r.ChoosePartition != (r.DiskSequence == 0) || r.Partition == "" && (r.Offset > 0 || r.Dir != "" && !r.NewDir) {
		return "", 0, errors.New("invalid request")
	}
	// Transfer and Write share the store lock. Never mount a key while a
	// redirect owns it, even if the request was already in flight.
	if s.transferred[r.BusId] != 0 {
		return "", 0, errors.New("USB device transferred")
	}
	s.wake()
	var errs []error
	for _, p := range s.Partitions() {
		if p.BusID != r.BusId || r.Partition != "" && r.Partition != p.Name {
			continue
		}
		if s.busy(p) {
			return "", 0, errUpdate
		}
		seq, err := s.diskSequence(p)
		if err != nil {
			return "", 0, err
		}
		if r.DiskSequence != 0 && seq != r.DiskSequence {
			return "", 0, errors.New("USB disk changed")
		}
		written, err := writeOn(p, r, seq)
		if err == nil {
			return p.Name + "/" + written, seq, nil
		}
		if r.Partition != "" {
			return "", 0, err
		}
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return "", 0, errors.New("no such device")
	}
	return "", 0, errors.Join(errs...)
}

// A replugged disk may reuse both the USB port and the partition name.
func (s *Store) diskSequence(p Partition) (uint64, error) {
	raw, err := os.ReadFile(filepath.Join(s.Block, strings.TrimRight(p.Name, "0123456789"), "diskseq"))
	if err != nil {
		return 0, err
	}
	seq, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || seq == 0 {
		return 0, errors.New("invalid disk sequence")
	}
	return seq, nil
}

// The partition is unmounted before the answer, its data written to the key.
func (s *Store) writeOn(p Partition, r *usbvmv1.WriteFile, seq uint64) (string, error) {
	dir, err := s.mountWritable(p)
	if err != nil {
		return "", err
	}
	if now, err := s.diskSequence(p); err != nil || now != seq {
		return "", errors.Join(errors.New("USB disk changed"), unmountWritable(dir))
	}
	written, err := writeIn(dir, r)
	return written, errors.Join(err, unmountWritable(dir))
}

func (s *Store) mountWritable(p Partition) (string, error) {
	dir := filepath.Join(s.Mounts, p.Name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	flags := uintptr(syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC | syscall.MS_NOATIME)
	var errs []error
	mounted := false
	for _, f := range writableSystems {
		err := syscall.Mount(filepath.Join(s.Dev, p.Name), dir, f.name, flags, f.options)
		if err == nil {
			mounted = true
			break
		}
		errs = append(errs, err)
	}
	if !mounted {
		return "", errors.Join(errs...)
	}
	return dir, nil
}

func unmountWritable(dir string) error {
	if err := syscall.Unmount(dir, 0); err != nil {
		_ = syscall.Unmount(dir, syscall.MNT_DETACH)
		return err
	}
	return nil
}

// free gives name, or the first of name-2 to name-9, before ext, that exists
// as neither taken(n) tells; false when all are taken.
func free(name, ext string, taken func(string) bool) (string, bool) {
	for i := 1; i <= 9; i++ {
		candidate := name + ext
		if i > 1 {
			candidate = name + "-" + strconv.Itoa(i) + ext
		}
		if !taken(candidate) {
			return candidate, true
		}
	}
	return "", false
}

// writeIn writes the part r in the file system mounted at mount, never
// following a link nor replacing a file, and gives the path written.
func writeIn(mount string, r *usbvmv1.WriteFile) (string, error) {
	root, err := os.OpenRoot(mount)
	if err != nil {
		return "", err
	}
	defer root.Close()
	exists := func(n string) bool { _, err := root.Lstat(n); return !errors.Is(err, fs.ErrNotExist) }
	folder := r.Dir
	if r.NewDir {
		var ok bool
		if folder, ok = free(r.Dir, "", exists); !ok {
			return "", errors.New("names taken")
		}
		if err := root.Mkdir(folder, 0o755); err != nil {
			return "", err
		}
	} else if folder != "" {
		if info, err := root.Lstat(folder); err != nil || !info.IsDir() {
			return "", errors.New("no such folder")
		}
	}
	at := func(n string) string {
		if folder == "" {
			return n
		}
		return folder + "/" + n
	}
	name := r.Name
	if r.Offset == 0 {
		ext := filepath.Ext(r.Name)
		var ok bool
		if name, ok = free(strings.TrimSuffix(r.Name, ext), ext, func(n string) bool { return exists(at(n)) || exists(at(partial(n))) }); !ok {
			return "", errors.New("names taken")
		}
	}
	hidden := at(partial(name))
	var f *os.File
	if r.Offset == 0 {
		f, err = root.OpenFile(hidden, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	} else {
		// The next part of the file begun, exactly where it is.
		var info fs.FileInfo
		if info, err = root.Lstat(hidden); err == nil && (!info.Mode().IsRegular() || uint64(info.Size()) != r.Offset) {
			err = errors.New("not the file begun")
		}
		if err == nil {
			f, err = root.OpenFile(hidden, os.O_WRONLY|os.O_APPEND, 0)
		}
	}
	if err != nil {
		return "", err
	}
	_, err = f.Write(r.Data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && r.Last {
		if exists(at(name)) {
			err = errors.New("name taken meanwhile")
		} else {
			err = root.Rename(hidden, at(name))
		}
	}
	if err != nil {
		_ = root.Remove(hidden)
		return "", err
	}
	return at(name), nil
}
