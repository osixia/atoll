// Package isletimages keeps the images of the islets common to the people of
// the computer (ARCHITECTURE.md 2.1, 12.9): each under the
// print of its disk, written by osixia-atoll-agent alone, read only for all. A
// person's islet stands on one of them, so that an account changing it would
// change the islets of the others: what is kept is a copy made here, whose
// print, computed while copying, is the one its manifest names; the disk is
// never parsed, only copied and hashed.
package isletimages

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletfile"
)

// Images is the directory of the common images.
const Images = agentipc.Images

const (
	diskFile       = "reference.qcow2"
	manifestFile   = "manifest.json"
	signatureFile  = "manifest.sig"
	incoming       = ".incoming-"
	TransferPrefix = ".transfer-"
)

// ErrDisk refuses a disk that is not the one of its manifest, saying nothing
// else of the file.
var ErrDisk = errors.New("Le disque de cet îlot ne correspond pas à son fichier.")

var validPrint = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Has tells whether dir keeps the image of print.
func Has(dir, print string) bool { return HasOf(dir, print, uint32(os.Geteuid())) }

// HasOf is Has for the images owner keeps, read from another account: the
// worker of an islet, which runs as it, reads those osixia-atoll-agent keeps.
func HasOf(dir, print string, owner uint32) bool {
	if !validPrint.MatchString(print) {
		return false
	}
	parent, err := os.Lstat(filepath.Join(dir, print))
	if err != nil {
		return false
	}
	st, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != owner || parent.Mode().Perm()&0022 != 0 {
		return false
	}
	info, err := os.Lstat(filepath.Join(dir, print, diskFile))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0222 != 0 {
		return false
	}
	file, ok := info.Sys().(*syscall.Stat_t)
	return ok && file.Uid == owner && file.Nlink == 1
}

// Keep copies the disk at path, of manifest m (manifest and signature its
// file, kept beside it), into dir under its print, unless already there.
// path comes from the interface: a regular file of owner, the session
// account, never followed through a link, of the size m gives; root thus
// never reads a file the session could not. The copy is kept only if its
// print, computed while writing it, is the one of m, then published at once,
// read only for all. progress, when given, is told the bytes copied.
func Keep(dir string, m isletfile.Manifest, manifest, signature []byte, path string, owner int, progress func(done int64)) error {
	return KeepContext(context.Background(), dir, m, manifest, signature, path, owner, progress)
}
func KeepContext(ctx context.Context, dir string, m isletfile.Manifest, manifest, signature []byte, path string, owner int, progress func(done int64)) error {
	return keepFile(ctx, dir, m.Disk.SHA256, m.Disk.Size, manifest, signature, nil, path, owner, progress, nil, nil)
}

// KeepChecked is KeepContext whose copy is published only if check, run once
// the copy is complete, still admits it: a trust withdrawn during a copy
// never leaves the image kept. When the image is already kept, by this call
// or another, check is still run, and its refusal returned, but the image,
// not of this call, is left. inspect, nil for an image a publisher trusted
// signed, checks the disk copied before it is published (InspectChain).
func KeepChecked(ctx context.Context, dir string, m isletfile.Manifest, manifest, signature []byte, path string, owner int, progress func(done int64), check func() error, inspect Inspect) error {
	return keepFile(ctx, dir, m.Disk.SHA256, m.Disk.Size, manifest, signature, nil, path, owner, progress, check, inspected(m, inspect))
}

// KeepFrozen keeps the frozen state of an islet, written by its account at
// path, as the reference print (ARCHITECTURE.md 12.11): the manifest and the
// signature of the signed image it descends from, and frozen.json, its image
// under it. The copy is hashed: a file changed meanwhile is refused.
func KeepFrozen(ctx context.Context, dir, print string, size int64, manifest, signature, frozen []byte, path string, owner int) error {
	if len(frozen) == 0 {
		return ErrDisk
	}
	return keepFile(ctx, dir, print, size, manifest, signature, frozen, path, owner, nil, nil, nil)
}

func keepFile(ctx context.Context, dir, print string, size int64, manifest, signature, frozen []byte, path string, owner int, progress func(done int64), check func() error, inspect func(context.Context, string) error) error {
	if !validPrint.MatchString(print) || size <= 0 || owner < 0 {
		return ErrDisk
	}
	if check == nil {
		check = func() error { return nil }
	}
	if Has(dir, print) {
		return check()
	}
	src, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ErrDisk
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return ErrDisk
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != uint32(owner) {
		return ErrDisk
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	temporary, err := os.MkdirTemp(dir, incoming)
	if err != nil {
		return err
	}
	kept := false
	defer func() {
		if !kept {
			_ = os.RemoveAll(temporary)
		}
	}()
	if err := copyHashed(contextReader{ctx: ctx, r: src}, filepath.Join(temporary, diskFile), size, print, progress); err != nil {
		return err
	}
	if err := writeReadOnly(filepath.Join(temporary, manifestFile), manifest); err != nil {
		return err
	}
	if len(signature) > 0 {
		if err := writeReadOnly(filepath.Join(temporary, signatureFile), signature); err != nil {
			return err
		}
	}
	if len(frozen) > 0 {
		if err := writeReadOnly(filepath.Join(temporary, FrozenFile), frozen); err != nil {
			return err
		}
	}
	if inspect != nil {
		if err := inspect(ctx, temporary); err != nil {
			return err
		}
	}
	if err := os.Chmod(temporary, 0o755); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	if err := os.Rename(temporary, filepath.Join(dir, print)); err != nil {
		// Kept meanwhile by another copy of the same print.
		if Has(dir, print) {
			return check()
		}
		return err
	}
	kept = true
	syncDir(dir)
	return nil
}

// copyHashed writes size bytes of src to path, and keeps them only if their
// print is print.
// FrozenFile, beside a frozen reference, names the image under it.
const FrozenFile = "frozen.json"

func copyHashed(src io.Reader, path string, size int64, print string, progress func(int64)) error {
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	h := sha256.New()
	var w io.Writer = io.MultiWriter(out, h)
	if progress != nil {
		w = &counting{w: w, progress: progress}
	}
	n, err := io.Copy(w, io.LimitReader(src, size+1))
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return context.Canceled
		}
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == syscall.ENOSPC {
			return errors.New("Il n’y a plus assez de place sur cet ordinateur pour cet îlot.")
		}
		return ErrDisk
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != print {
		return ErrDisk
	}
	if err := out.Sync(); err != nil {
		return err
	}
	return out.Chmod(0o444)
}

// counting tells progress the bytes written through it.
type counting struct {
	w        io.Writer
	done     int64
	progress func(int64)
}

func (c *counting) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.done += int64(n)
	c.progress(c.done)
	return n, err
}

// Catalog proofs may include authenticated listings, even for shared disks.
func metadataMode(name string) os.FileMode {
	if name == "catalog.json" || name == "catalog.sig" {
		return 0400
	}
	return 0444
}

func writeReadOnly(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return f.Chmod(metadataMode(filepath.Base(path)))
}

// Remove removes the image or the base of print from dir.
func Remove(dir, print string) error {
	if !validPrint.MatchString(print) {
		return errors.New("invalid print")
	}
	return os.RemoveAll(filepath.Join(dir, print))
}

// List gives the prints dir keeps.
func List(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && validPrint.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

// Clean removes the copies an interruption left in dir.
func Clean(dir string) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		log.Printf("islet images: %v", err)
		return
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), incoming) || strings.HasPrefix(e.Name(), TransferPrefix) {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				log.Printf("islet images: %v", err)
			}
		}
	}
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// Portable marks an image intentionally preloaded by an administrator's
// import. It stays available before the new person has made an instance.
func Portable(dir, print string) bool {
	if !validPrint.MatchString(print) {
		return false
	}
	info, err := os.Lstat(filepath.Join(dir, print, "portable"))
	return err == nil && info.Mode().IsRegular()
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// RegistryProof keeps the signed evidence beside a verified immutable image.
// dir is common (root owned), or a private store pinned by descriptors.
func RegistryProof(dir, print string, raw, signature []byte) error {
	if !validPrint.MatchString(print) || len(raw) > 1<<20 || len(signature) > 4096 {
		return ErrDisk
	}
	for name, data := range map[string][]byte{"catalog.json": raw, "catalog.sig": signature} {
		if err := replaceMetadata(filepath.Join(dir, print), name, data); err != nil {
			return err
		}
	}
	syncDir(filepath.Join(dir, print))
	return nil
}

// replaceMetadata writes data as name beside the image kept in parent, at
// once, in place of the one there.
func replaceMetadata(parent, name string, data []byte) error {
	f, err := os.CreateTemp(parent, ".catalog-*")
	if err != nil {
		return err
	}
	partial := f.Name()
	defer os.Remove(partial)
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Chmod(metadataMode(name)); err != nil {
		return err
	}
	return os.Rename(partial, filepath.Join(parent, name))
}

// Unsigned tells whether dir keeps the image of print under a manifest that
// trusted does not admit: a file without a signature, or whose publisher was
// not trusted then.
func Unsigned(dir, print string, trusted func(manifest, signature []byte) bool) (bool, error) {
	if !Has(dir, print) {
		return false, nil
	}
	manifest, err := ReadMetadata(dir, print, manifestFile, isletfile.MaxManifest)
	if err != nil {
		return false, err
	}
	signature, err := ReadMetadata(dir, print, signatureFile, 4096)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return !trusted(manifest, signature), nil
}

// Endorse gives the image dir keeps the manifest m and its signature, which
// the caller verified, in place of those it was kept with. The disk does not
// change: m must be of this very disk, over the same image, for the islets
// over it are started on what its manifest says. target is dir, or the pinned
// directory of the same personal images (Private).
func Endorse(dir, target string, m isletfile.Manifest, manifest, signature []byte) error {
	print := m.Disk.SHA256
	if !Has(dir, print) || !Has(target, print) || len(signature) == 0 || len(signature) > 4096 || len(manifest) > isletfile.MaxManifest {
		return ErrDisk
	}
	raw, err := ReadMetadata(dir, print, manifestFile, isletfile.MaxManifest)
	if err != nil {
		return err
	}
	kept, err := isletfile.ParseManifest(raw)
	if err != nil || kept.Disk != m.Disk || kept.Architecture != m.Architecture || (kept.From == nil) != (m.From == nil) ||
		m.From != nil && (kept.From.SHA256 != m.From.SHA256 || kept.From.Capacity != m.From.Capacity) {
		return ErrDisk
	}
	// The manifest first: cut before its signature, the image is still one
	// nobody signed, and the next addition completes it.
	parent := filepath.Join(target, print)
	if err := replaceMetadata(parent, manifestFile, manifest); err != nil {
		return err
	}
	if err := replaceMetadata(parent, signatureFile, signature); err != nil {
		return err
	}
	syncDir(parent)
	return nil
}

// KeepStreamContext is used only for an authenticated encrypted pending import,
// after its personal vault has opened. It never creates a clear staging file
// outside that vault. inspect is that of KeepChecked.
func KeepStreamContext(ctx context.Context, dir string, m isletfile.Manifest, manifest, signature []byte, source io.Reader, inspect Inspect) error {
	if !validPrint.MatchString(m.Disk.SHA256) || m.Disk.Size <= 0 {
		return ErrDisk
	}
	if Has(dir, m.Disk.SHA256) {
		return nil
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	temporary, err := os.MkdirTemp(dir, incoming)
	if err != nil {
		return err
	}
	defer os.RemoveAll(temporary)
	if err := copyHashed(contextReader{ctx: ctx, r: source}, filepath.Join(temporary, diskFile), m.Disk.Size, m.Disk.SHA256, nil); err != nil {
		return err
	}
	if err := writeReadOnly(filepath.Join(temporary, manifestFile), manifest); err != nil {
		return err
	}
	if len(signature) > 0 {
		if err := writeReadOnly(filepath.Join(temporary, signatureFile), signature); err != nil {
			return err
		}
	}
	if check := inspected(m, inspect); check != nil {
		if err := check(ctx, temporary); err != nil {
			return err
		}
	}
	if err := os.Chmod(temporary, 0755); err != nil {
		return err
	}
	if err := os.Rename(temporary, filepath.Join(dir, m.Disk.SHA256)); err != nil {
		if Has(dir, m.Disk.SHA256) {
			return nil
		}
		return err
	}
	syncDir(dir)
	return nil
}
