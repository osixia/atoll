package builder

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletfile"
)

// Where the islet a build starts from is read (ARCHITECTURE.md 12.9): a
// file, whole or in parts as a catalog publishes it (file.atoll.0, .1…), or
// an image kept on this computer, in images/<print>/. None is trusted: each
// is read as one islet file, by isletfile.Open, its disk checked against its
// manifest as it is copied (useParent).

var validPrint = regexp.MustCompile(`^[0-9a-f]{64}$`)

// maxSignature bounds what is read of a kept signature: isletfile.Open
// refuses one of another size.
const maxSignature = 4 << 10

// isletSource is a file of an islet at path, or the image kept in the
// folder path.
type isletSource struct {
	path string
	kept bool
}

func (src isletSource) String() string { return src.path }

// open gives the bytes of the islet file of src.
func (src isletSource) open() (io.ReadCloser, error) {
	if src.kept {
		return openKept(src.path)
	}
	return openIslet(src.path)
}

// hasIslet tells whether the file of an islet is at path, whole or in parts.
func hasIslet(path string) bool {
	if _, err := os.Stat(path); err == nil {
		return true
	}
	_, err := os.Stat(path + ".0")
	return err == nil
}

// openIslet opens the file of an islet at path: whole, else its parts,
// path.0, path.1… read in order as one, catalog.MaxParts at most, numbered
// without gap.
func openIslet(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return f, err
	}
	parts, err := isletParts(path)
	if err != nil {
		return nil, err
	}
	return &partsReader{paths: parts}, nil
}

// isletParts lists the parts of the file at path: path.0 first, then each
// next number up to the last, all regular files; another number beside
// them, beyond a missing one or written otherwise (01), refuses them all.
func isletParts(path string) ([]string, error) {
	others, err := filepath.Glob(globEscape(path) + ".*")
	if err != nil {
		return nil, err
	}
	numbers := map[int]bool{}
	for _, other := range others {
		suffix := strings.TrimPrefix(other, path+".")
		n, err := strconv.Atoi(suffix)
		if err != nil || n < 0 || strconv.Itoa(n) != suffix {
			if suffix != "" && strings.Trim(suffix, "0123456789") == "" {
				return nil, fmt.Errorf("%s : partie mal numérotée.", filepath.Base(other))
			}
			continue
		}
		if n >= catalog.MaxParts {
			return nil, fmt.Errorf("%s : plus de %d parties.", filepath.Base(path), catalog.MaxParts)
		}
		numbers[n] = true
	}
	if len(numbers) == 0 {
		return nil, os.ErrNotExist
	}
	parts := make([]string, len(numbers))
	for i := range parts {
		if !numbers[i] {
			return nil, fmt.Errorf("%s : la partie %d manque.", filepath.Base(path), i)
		}
		parts[i] = fmt.Sprintf("%s.%d", path, i)
		if info, err := os.Stat(parts[i]); err != nil || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s : partie illisible.", filepath.Base(parts[i]))
		}
	}
	return parts, nil
}

// globEscape keeps the special characters of a path out of a pattern.
func globEscape(path string) string {
	var b strings.Builder
	for _, r := range path {
		if strings.ContainsRune(`*?[\`, r) {
			b.WriteRune('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// partsReader reads its files one after the other, each open only while it
// is read.
type partsReader struct {
	paths []string
	f     *os.File
}

func (p *partsReader) Read(b []byte) (int, error) {
	for {
		if p.f == nil {
			if len(p.paths) == 0 {
				return 0, io.EOF
			}
			f, err := os.Open(p.paths[0])
			if err != nil {
				return 0, err
			}
			p.f, p.paths = f, p.paths[1:]
		}
		n, err := p.f.Read(b)
		if errors.Is(err, io.EOF) {
			p.f.Close()
			p.f = nil
			if n == 0 {
				continue
			}
			err = nil
		}
		return n, err
	}
}

func (p *partsReader) Close() error {
	p.paths = nil
	if p.f == nil {
		return nil
	}
	err := p.f.Close()
	p.f = nil
	return err
}

// openKept gives the image kept in dir as the islet file it came from: its
// manifest and signature as they were, then its disk, none followed through
// a link. Nothing is written: the file is made as it is read.
func openKept(dir string) (io.ReadCloser, error) {
	raw, err := readKept(filepath.Join(dir, parentManifest), isletfile.MaxManifest)
	if err != nil {
		return nil, err
	}
	signature, err := readKept(filepath.Join(dir, parentSignature), maxSignature)
	if errors.Is(err, os.ErrNotExist) {
		signature = nil
	} else if err != nil {
		return nil, err
	}
	disk, size, err := openRegular(filepath.Join(dir, parentDisk))
	if err != nil {
		return nil, err
	}
	r, w := io.Pipe()
	go func() {
		err := isletfile.Write(w, raw, signature, io.LimitReader(disk, size), size)
		disk.Close()
		w.CloseWithError(err)
	}()
	return r, nil
}

// openRegular opens the regular file at path, never through a link, with
// its size.
func openRegular(path string) (*os.File, int64, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, 0, fmt.Errorf("%s : pas un fichier", filepath.Base(path))
	}
	return f, info.Size(), nil
}

// readKept reads the small regular file at path, max bytes at most.
func readKept(path string, max int64) ([]byte, error) {
	f, _, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s : trop grand", filepath.Base(path))
	}
	return b, nil
}

// maxKept bounds the images read in one folder of kept images.
const maxKept = 4096

// keptIslet is an image kept on this computer, in dir, of manifest m.
type keptIslet struct {
	dir string
	m   isletfile.Manifest
}

// keptIslets gives the images of islet kept in the folders of roots, each
// once, the first folder first: only those whose manifest a key of keys
// signs for its publisher, so that the name of the islet is the word of its
// publisher, never of whoever wrote the folder.
func keptIslets(roots []string, islet string, keys []isletfile.Key) []keptIslet {
	var found []keptIslet
	seen := map[string]bool{}
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil || len(entries) > maxKept {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || !validPrint.MatchString(e.Name()) || seen[e.Name()] {
				continue
			}
			dir := filepath.Join(root, e.Name())
			raw, err := readKept(filepath.Join(dir, parentManifest), isletfile.MaxManifest)
			if err != nil {
				continue
			}
			signature, err := readKept(filepath.Join(dir, parentSignature), maxSignature)
			if err != nil {
				continue
			}
			m, verified, err := isletfile.VerifyManifest(raw, signature, keys)
			if err != nil || !verified || m.Publisher == nil || m.Publisher.Islet != islet || m.Disk.SHA256 != e.Name() {
				continue
			}
			seen[e.Name()] = true
			found = append(found, keptIslet{dir: dir, m: m})
		}
	}
	return found
}

// chooseKept picks among the kept images of an islet the one tag names: the
// version of that name; the only one kept; for catalog.Latest, the last
// made of one publisher. Any other tag is known only of a catalog: with
// several versions kept, the choice is left to the person.
func chooseKept(found []keptIslet, islet, tag string) (keptIslet, error) {
	for _, k := range found {
		if k.m.Version == tag {
			return k, nil
		}
	}
	switch {
	case len(found) == 0:
		return keptIslet{}, os.ErrNotExist
	case len(found) == 1:
		return found[0], nil
	}
	if tag == catalog.Latest {
		last := found[0]
		for _, k := range found[1:] {
			if k.m.Publisher.ID != last.m.Publisher.ID {
				return keptIslet{}, fmt.Errorf("%s est gardé ici de plusieurs éditeurs : mettez le fichier voulu dans le dossier de sortie.", islet)
			}
			if k.m.Created.After(last.m.Created) {
				last = k
			}
		}
		return last, nil
	}
	return keptIslet{}, fmt.Errorf("%s est gardé ici en plusieurs versions, sans son étiquette %s : mettez le fichier voulu dans le dossier de sortie.", islet, tag)
}
