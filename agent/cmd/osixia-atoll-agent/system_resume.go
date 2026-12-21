package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

type systemRange func(context.Context, string, int64, int64) (io.ReadCloser, int64, error)

// Only network payloads use this private directory. The manifest, signatures,
// commit and inventory are obtained and verified anew before opening it.
type systemResume struct {
	root, dir string
	get       systemRange
	valid     func() bool
	reused    bool
	buffer    []byte
}

func (r *systemResume) start(doc []byte) error {
	r.reused = false
	r.buffer = make([]byte, 32<<10)
	r.dir = filepath.Join(r.root, fmt.Sprintf("%x", sha256.Sum256(doc)))
	if info, err := os.Lstat(r.root); err == nil && info.IsDir() {
		if sub, err := os.Lstat(r.dir); err == nil && sub.IsDir() {
			r.reused = true
			return nil
		}
	}
	if err := os.RemoveAll(r.root); err != nil {
		return err
	}
	return os.MkdirAll(r.dir, 0700)
}

// Flat names inside a fresh, agent-owned directory. A cache entry is
// never used as a repository, configuration or list of files to install.
func (r *systemResume) path(name string) string {
	return filepath.Join(r.dir, fmt.Sprintf("%x", sha256.Sum256([]byte(name))))
}

func (r *systemResume) credit(name string, limit int64) int64 {
	if r == nil || !r.reused {
		return 0
	}
	path := r.path(name)
	for _, file := range []string{path, path + ".part"} {
		if info, err := os.Lstat(file); err == nil && info.Mode().IsRegular() && info.Size() <= limit {
			return info.Size()
		}
	}
	return 0
}

func (r *systemResume) transfer(ctx context.Context, dir, name string, limit int64, want string) error {
	if ctx.Err() != nil || !r.valid() {
		return context.Canceled
	}
	if !filepath.IsLocal(name) || limit <= 0 {
		return errors.New("invalid system object")
	}
	path := r.path(name)
	part := path + ".part"
	current := path
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	complete := err == nil
	if errors.Is(err, os.ErrNotExist) {
		current = part
		f, err = os.OpenFile(part, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Size() > limit {
		return errors.New("invalid cached system object")
	}
	offset := info.Size()
	h := sha256.New()
	if want != "" && offset > 0 {
		if n, err := io.CopyBuffer(h, io.LimitReader(f, offset), r.buffer); err != nil || n != offset {
			return errors.New("cannot read cached object")
		}
	}
	if !complete {
		// A connection can close after the last byte but before its end marker.
		// A retry must still obtain a complete response.
		if offset == limit {
			offset = 0
		}
		in, start, err := r.get(ctx, name, limit, offset)
		if err != nil {
			return err
		}
		defer in.Close()
		if start != offset && start != 0 {
			return errors.New("invalid download offset")
		}
		if start == 0 {
			h.Reset()
			if info.Size() != 0 {
				if err := f.Truncate(0); err != nil {
					return err
				}
			}
		}
		if info.Size() > 0 {
			if _, err := f.Seek(start, io.SeekStart); err != nil {
				return err
			}
		}
		var out io.Writer = f
		if want != "" {
			out = io.MultiWriter(f, h)
		}
		n, err := io.CopyBuffer(out, io.LimitReader(in, limit-start+1), r.buffer)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		offset = start + n
		if n == 0 || offset > limit {
			os.Remove(part)
			return errors.New("invalid resumed system object")
		}
	}
	// filez is compressed. Its signed digest covers the unpacked content,
	// checked by OSTree on import or by fsck before publication to USB.
	if offset == 0 || (want == "" && offset != limit) || (want != "" && hex.EncodeToString(h.Sum(nil)) != want) {
		os.Remove(current)
		return errors.New("invalid system object after resume")
	}
	if err := f.Close(); err != nil {
		return err
	}
	if !complete {
		if err := os.Rename(part, path); err != nil {
			return err
		}
	}
	dst := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return err
	}
	return os.Link(path, dst)
}
