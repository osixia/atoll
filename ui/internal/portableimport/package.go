// Package portableimport reads a verified handoff inside the person's new
// vault. It still treats its files and metadata as untrusted session input.
package portableimport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"io"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/osixia/atoll/contracts/portable"
	"golang.org/x/sys/unix"
)

type Package struct {
	Metadata    portable.Package
	root, space *os.File
}

func Open(space string) (*Package, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, space, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	parent := os.NewFile(uintptr(fd), space)
	rootfd, err := unix.Openat2(fd, portable.PackageName, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		parent.Close()
		return nil, err
	}
	p := &Package{space: parent, root: os.NewFile(uintptr(rootfd), portable.PackageName)}
	file, err := p.read("manifest.json")
	if err != nil {
		p.Close()
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, portable.MaxManifest+1))
	file.Close()
	if err != nil || len(raw) > portable.MaxManifest {
		p.Close()
		return nil, portable.ErrInvalid
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&p.Metadata) != nil || decoder.Decode(new(any)) != io.EOF {
		p.Close()
		return nil, portable.ErrInvalid
	}
	if err := p.Metadata.Validate(); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}
func (p *Package) Close() { p.root.Close(); p.space.Close() }
func regular(fd int, name string) (*os.File, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Getuid()) || st.Nlink != 1 {
		unix.Close(fd)
		return nil, portable.ErrInvalid
	}
	return os.NewFile(uintptr(fd), name), nil
}
func (p *Package) read(name string) (*os.File, error) {
	if !portable.ValidPath(name) {
		return nil, portable.ErrInvalid
	}
	fd, err := unix.Openat2(int(p.root.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	return regular(fd, name)
}
func (p *Package) Read(file portable.File) (*os.File, error) {
	f, err := p.read("content/" + file.Path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || info.Size() != file.Size {
		f.Close()
		return nil, portable.ErrInvalid
	}
	return f, nil
}
func (p *Package) Verify(ctx context.Context, file portable.File) error {
	input, err := p.Read(file)
	if err != nil {
		return err
	}
	defer input.Close()
	return verify(ctx, input, file)
}
func verify(ctx context.Context, input *os.File, file portable.File) error {
	h := sha256.New()
	n, err := io.Copy(h, contextReader{ctx, file.Reader(input)})
	if err != nil {
		return err
	}
	if n != file.StoredSize() || hex.EncodeToString(h.Sum(nil)) != file.Print {
		return portable.ErrInvalid
	}
	return nil
}

type contextReader struct {
	context.Context
	io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if err := r.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(b)
}

// RestoreFiles never overwrites existing work. A completed identical file is
// recognized after interruption; a conflicting file asks for intervention.
func (p *Package) RestoreFiles(ctx context.Context) error {
	for _, file := range p.Metadata.Files {
		if strings.HasPrefix(file.Path, "islets/") || file.Path == "preferences.json" {
			continue
		}
		if err := p.restore(ctx, file); err != nil {
			return err
		}
	}
	return nil
}
func (p *Package) restore(ctx context.Context, file portable.File) error {
	input, err := p.Read(file)
	if err != nil {
		return err
	}
	defer input.Close()
	return p.restoreInput(ctx, file, input)
}
func (p *Package) restoreInput(ctx context.Context, file portable.File, input io.ReaderAt) error {
	parentfd, err := unix.Dup(int(p.space.Fd()))
	if err != nil {
		return err
	}
	parent := os.NewFile(uintptr(parentfd), "destination")
	defer func() { parent.Close() }()
	parts := strings.Split(path.Dir(file.Path), "/")
	if parts[0] != "." {
		for _, part := range parts {
			if err := unix.Mkdirat(int(parent.Fd()), part, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
				return err
			}
			next, err := unix.Openat2(int(parent.Fd()), part, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
			if err != nil {
				return err
			}
			parent.Close()
			parent = os.NewFile(uintptr(next), part)
		}
	}
	name := path.Base(file.Path)
	existing, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err == nil {
		f, err := regular(existing, name)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if info.Size() != file.Size {
			return errors.New("Un fichier à reprendre existe déjà avec un contenu différent.")
		}
		if err := verify(ctx, f, file); err != nil {
			return errors.New("Un fichier à reprendre existe déjà avec un contenu différent.")
		}
		return nil
	}
	if !errors.Is(err, unix.ENOENT) {
		return err
	}
	// A random preparation name prevents incomplete writes from becoming a
	// destination file. Rename publishes without replacing a concurrent writer.
	tmp, err := os.CreateTemp("/proc/self/fd/"+fdString(parent), ".transfer-")
	if err != nil {
		return err
	}
	tmpName := path.Base(tmp.Name())
	defer tmp.Close()
	defer unix.Unlinkat(int(parent.Fd()), tmpName, 0)
	h := sha256.New()
	writer := portable.NewWriter(tmp, file)
	n, err := io.Copy(io.MultiWriter(writer, h), contextReader{ctx, file.Reader(input)})
	if err != nil {
		return err
	}
	if n != file.StoredSize() || hex.EncodeToString(h.Sum(nil)) != file.Print {
		return portable.ErrInvalid
	}
	if err := writer.Finish(); err != nil {
		return err
	}
	if err := unix.Renameat2(int(parent.Fd()), tmpName, int(parent.Fd()), name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return parent.Sync()
}
func fdString(f *os.File) string { return strconv.FormatUint(uint64(f.Fd()), 10) }

// Copy verifies a file while copying its allocated bytes to a fresh working
// file. The original handoff stays intact so an interrupted step can retry.
func (p *Package) Copy(ctx context.Context, file portable.File, target string) error {
	input, err := p.Read(file)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer output.Close()
	h := sha256.New()
	writer := portable.NewWriter(output, file)
	n, err := io.Copy(io.MultiWriter(writer, h), contextReader{ctx, file.Reader(input)})
	if err != nil {
		return err
	}
	if n != file.StoredSize() || hex.EncodeToString(h.Sum(nil)) != file.Print {
		return portable.ErrInvalid
	}
	return writer.Finish()
}

func (p *Package) RestorePreferences(ctx context.Context, transform func([]byte) ([]byte, error)) error {
	for _, file := range p.Metadata.Files {
		if file.Path != "preferences.json" {
			continue
		}
		if file.Sparse {
			return portable.ErrInvalid
		}
		input, err := p.Read(file)
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(input, 256<<10+1))
		input.Close()
		if err != nil || len(raw) > 256<<10 || int64(len(raw)) != file.Size {
			return portable.ErrInvalid
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != file.Print {
			return portable.ErrInvalid
		}
		raw, err = transform(raw)
		if err != nil {
			return err
		}
		sum = sha256.Sum256(raw)
		file.Print = hex.EncodeToString(sum[:])
		file.Size = int64(len(raw))
		file.Sparse = false
		file.Extents = nil
		return p.restoreInput(ctx, file, bytes.NewReader(raw))
	}
	return nil
}
