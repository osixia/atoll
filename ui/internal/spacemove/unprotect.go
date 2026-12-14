package spacemove

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// CopyOut makes a complete, durable copy without removing anything in from.
// stage is outside the real clear space: an interrupted copy cannot be mistaken
// for the complete source on the next startup. final is its published path.
func CopyOut(ctx context.Context, from, stage, final string, progress func(int64, int64)) error {
	total, err := size(from)
	if err != nil {
		return err
	}
	var disk unix.Statfs_t
	if err := unix.Statfs(stage, &disk); err != nil {
		return err
	}
	if uint64(total)+(64<<20) > disk.Bavail*uint64(disk.Bsize) {
		return syscall.ENOSPC
	}
	c := &copier{ctx: ctx, total: total, progress: progress}
	if err := c.tree(ctx, from, stage); err != nil {
		return err
	}
	if err := rebaseTo(ctx, from, stage, final); err != nil {
		return err
	}
	var dirs []string
	err = filepath.WalkDir(stage, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			dirs = append(dirs, path)
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			if rest, ok := strings.CutPrefix(link, from+"/"); ok {
				if err := os.Remove(path); err != nil {
					return err
				}
				return os.Symlink(filepath.Join(final, rest), path)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := SyncDir(dirs[i]); err != nil {
			return err
		}
	}
	if progress != nil {
		progress(c.done, max(c.done, total))
	}
	return nil
}

func SyncDir(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// PublishOut changes only directory names. The old clear directory must have
// no personal data. Its private agent folder stays in backup until commit.
func PublishOut(stage, final string) (backup string, err error) {
	if Pending(final) {
		return "", errors.New("Des fichiers attendent encore d’être rangés dans votre espace protégé. Relancez Osixia Atoll avant de retirer le code de déverrouillage.")
	}
	backup, err = os.MkdirTemp(filepath.Dir(final), ".before-code-removal-")
	if err != nil {
		return "", err
	}
	if err = os.Remove(backup); err != nil {
		return "", err
	}
	if err = os.Rename(final, backup); errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		os.Remove(backup)
		return "", err
	}
	if err = os.Rename(stage, final); err != nil {
		if restoreErr := os.Rename(backup, final); restoreErr != nil {
			return backup, errors.Join(err, restoreErr)
		}
		return "", err
	}
	return backup, SyncDir(filepath.Dir(final))
}
