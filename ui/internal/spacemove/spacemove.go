// Package spacemove moves the space of the person, kept in clear in their
// directory, into their vault once they have one (ARCHITECTURE.md 6.0.1):
// by their own account, never by root, which touches nothing of theirs.
//
// The copy comes first, then the islets defined on the old files are
// defined again on the new ones (at the next start of the interface), and
// the old files go last: interrupted, it starts again from the beginning,
// the space in clear still whole.
package spacemove

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// ErrOpen tells that islets still run on the space in clear: they close
// first.
var ErrOpen = errors.New("des îlots sont encore ouverts")

// Machines are the VMs of the islets (environments.Libvirt).
type Machines interface {
	Using(ctx context.Context, dir string) (ids, open []string, err error)
}

const qemuImg = "/usr/bin/qemu-img"

// osixia-atoll-agent carries its own settings when the vault opens (personalSpace).
// The session must neither traverse nor remove this root-only directory.
const agentDirectory = ".osixia-atoll-agent"

// lostFound is where fsck puts what it saves, at the root of the ext4 of a
// vault: root's only, never the person's, neither moved nor walked.
const lostFound = "lost+found"

// notPersonal tells whether name, at the root of a space, is not the
// person's: the private directory of osixia-atoll-agent, lost+found.
func notPersonal(name string) bool { return name == agentDirectory || name == lostFound }

// skipped tells whether path is such a directory at the root of the space
// root, which the session leaves alone.
func skipped(root, path string) bool {
	return filepath.Dir(path) == filepath.Clean(root) && notPersonal(filepath.Base(path))
}

// Pending tells whether the space in clear, from, holds anything to move.
func Pending(from string) bool {
	entries, err := os.ReadDir(from)
	if err == nil {
		for _, entry := range entries {
			if !notPersonal(entry.Name()) {
				return true
			}
		}
	}
	return false
}

// Move moves from into to, telling progress the bytes copied of the total;
// ErrOpen while an islet runs on from.
func Move(ctx context.Context, m Machines, from, to string, progress func(done, total int64)) error {
	from, to = filepath.Clean(from), filepath.Clean(to)
	_, open, err := m.Using(ctx, from)
	if err != nil {
		return err
	}
	if len(open) > 0 {
		return ErrOpen
	}
	total, err := size(from)
	if err != nil {
		return err
	}
	c := &copier{ctx: ctx, total: total, progress: progress}
	if err := c.tree(ctx, from, to); err != nil {
		return err
	}
	// A disk on top of another in the space names it by its old place.
	if err := rebase(ctx, from, to); err != nil {
		return err
	}
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if notPersonal(e.Name()) {
			continue
		}
		if err := removeUserFiles(filepath.Join(from, e.Name()), filepath.Join(from, "islets", "references")); err != nil {
			return err
		}
	}
	return nil
}

// size is what the files of dir hold on the disk.
func size(dir string) (int64, error) {
	var total int64
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if path == filepath.Join(dir, "islets", "references") {
			return filepath.SkipDir
		}
		if skipped(dir, path) {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			total += min(stat.Blocks*512, info.Size())
		}
		return nil
	})
	return total, err
}

type copier struct {
	ctx         context.Context
	done, total int64
	progress    func(done, total int64)
	reported    int64
}

// tree copies the directory from into to, which may hold a part of it
// already: files, directories and links, with their rights; nothing else.
func (c *copier) tree(ctx context.Context, from, to string) error {
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if path == filepath.Join(from, "islets", "references") {
			return filepath.SkipDir
		}
		if skipped(from, path) {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if err := os.Mkdir(target, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			return os.Chmod(target, info.Mode().Perm())
		case d.Type()&fs.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			os.Remove(target)
			return os.Symlink(link, target)
		case d.Type().IsRegular():
			return c.file(path, target, info)
		}
		return nil
	})
}

// file copies a file, its holes kept: the disks of the islets are sparse.
func (c *copier) file(from, to string, info fs.FileInfo) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	os.Remove(to)
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, info.Mode().Perm())
	if err != nil {
		return err
	}
	size := info.Size()
	err = out.Truncate(size)
	for offset := int64(0); err == nil && offset < size; {
		var start, end int64
		start, err = unix.Seek(int(in.Fd()), offset, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) {
			err = nil
			break
		}
		if err != nil {
			break
		}
		if end, err = unix.Seek(int(in.Fd()), start, unix.SEEK_HOLE); err != nil {
			break
		}
		err = c.part(in, out, start, end)
		offset = end
	}
	if err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Chtimes(to, info.ModTime(), info.ModTime())
	}
	return err
}

func (c *copier) part(in, out *os.File, start, end int64) error {
	buf := make([]byte, 1<<20)
	for start < end {
		if c.ctx != nil {
			if err := c.ctx.Err(); err != nil {
				return err
			}
		}
		n, err := in.ReadAt(buf[:min(int64(len(buf)), end-start)], start)
		if n > 0 {
			if _, werr := out.WriteAt(buf[:n], start); werr != nil {
				return werr
			}
			start += int64(n)
			c.done += int64(n)
			// Told every 64 MiB, not at each part.
			if c.progress != nil && c.done-c.reported >= 64<<20 {
				c.reported = c.done
				c.progress(c.done, max(c.total, c.done))
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// rebase makes the disks copied to to that lie on a file of from lie on its
// copy, their data unchanged (qemu-img rebase -u).
func rebase(ctx context.Context, from, to string) error { return rebaseTo(ctx, from, to, to) }

func rebaseTo(ctx context.Context, from, to, final string) error {
	return filepath.WalkDir(to, func(path string, d fs.DirEntry, err error) error {
		if path == filepath.Join(to, "islets", "references") {
			return filepath.SkipDir
		}
		if skipped(to, path) {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if err != nil || !d.Type().IsRegular() || !strings.HasSuffix(path, ".qcow2") {
			return err
		}
		out, err := exec.CommandContext(ctx, qemuImg, "info", "--output=json", "-U", "-f", "qcow2", path).Output()
		if err != nil {
			return fmt.Errorf("qemu-img info %s: %w", path, err)
		}
		var info struct {
			Backing string `json:"backing-filename"`
		}
		if err := json.Unmarshal(out, &info); err != nil {
			return err
		}
		rest, ok := strings.CutPrefix(info.Backing, from+"/")
		if !ok {
			return nil
		}
		if out, err := exec.CommandContext(ctx, qemuImg, "rebase", "-u", "-F", "qcow2", "-b", filepath.Join(final, rest), path).CombinedOutput(); err != nil {
			return fmt.Errorf("qemu-img rebase %s: %w: %.300s", path, err, out)
		}
		return nil
	})
}

// Root-owned immutable references are carried and removed by osixia-atoll-agent.
func removeUserFiles(path, keep string) error {
	if path == keep {
		return nil
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return os.Remove(path)
	}
	list, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, e := range list {
		if err := removeUserFiles(filepath.Join(path, e.Name()), keep); err != nil {
			return err
		}
	}
	err = os.Remove(path)
	if errors.Is(err, syscall.ENOTEMPTY) {
		return nil
	}
	return err
}
