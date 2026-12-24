// Package statecopy keeps the state files of osixia-atoll-agent as the
// version of the system before left them, for that version alone to take
// back those it can no longer read once it runs again (ARCHITECTURE.md
// 13.3, « État d’Atoll et retour arrière »).
//
// The version that takes a copy back is older than the one that made it:
// this format never changes. A copy is a directory of root alone, with
// manifest.json, the version the files are of, the one they were copied
// for, and the print of each, and files/, their bytes as they were. The
// version that last wrote the state is a file of one line.
package statecopy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/strictjson"
)

const (
	format       = 1
	manifestName = "manifest.json"
	filesName    = "files"
	// MaxBytes and MaxFiles bound a copy, MaxFile one of its files.
	MaxBytes    = 64 << 20
	MaxFile     = 16 << 20
	MaxFiles    = 4096
	maxManifest = 2 << 20
)

var errInvalid = errors.New("state copy: invalid")

// ErrTooLarge refuses a state past the bounds of a copy.
var ErrTooLarge = errors.New("state copy: too large")

// Copy is the files, by their path in the directory of the state, of the
// version From, copied when To took its place.
type Copy struct {
	From, To string
	Files    map[string][]byte
}

type manifest struct {
	Format int                  `json:"format"`
	From   string               `json:"from"`
	To     string               `json:"to"`
	Files  map[string]fileEntry `json:"files"`
}

type fileEntry struct {
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
}

func print(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validPath(name string) bool {
	return name != "." && len(name) <= 512 && filepath.IsLocal(name) && filepath.Clean(name) == name
}

func (c Copy) check() error {
	if !installmedia.ValidVersion(c.From) || !installmedia.ValidVersion(c.To) || c.From == c.To {
		return errInvalid
	}
	if len(c.Files) > MaxFiles {
		return ErrTooLarge
	}
	total := 0
	for name, data := range c.Files {
		if !validPath(name) {
			return errInvalid
		}
		if total += len(data); len(data) > MaxFile || total > MaxBytes {
			return ErrTooLarge
		}
	}
	return nil
}

// ReadFile reads a regular file of at most max bytes, no link followed.
func ReadFile(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, ErrTooLarge
	}
	return data, nil
}

// Collect reads the files of the state dir that take names, by their path
// in it; a write cut before its rename (a name that starts by a point) is
// not one. A file that cannot be read whole refuses them all.
func Collect(dir string, take func(name string) bool) (map[string][]byte, error) {
	files := map[string][]byte{}
	total := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil
		}
		name, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() || !take(name) {
			return nil
		}
		data, err := ReadFile(path, MaxFile)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if total += len(data); total > MaxBytes || len(files) >= MaxFiles {
			return ErrTooLarge
		}
		files[name] = data
		return nil
	})
	return files, err
}

// Write puts c at path, whole or not at all, and on the disk when it
// returns; one there before goes.
func Write(path string, c Copy) error {
	if err := c.check(); err != nil {
		return err
	}
	parent := filepath.Dir(path)
	tmp, err := os.MkdirTemp(parent, "."+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	m := manifest{Format: format, From: c.From, To: c.To, Files: map[string]fileEntry{}}
	for _, name := range slices.Sorted(maps.Keys(c.Files)) {
		data := c.Files[name]
		if err := writeNew(filepath.Join(tmp, filesName, name), data); err != nil {
			return err
		}
		m.Files[name] = fileEntry{Size: len(data), SHA256: print(data)}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(raw) > maxManifest {
		return ErrTooLarge
	}
	if err := writeNew(filepath.Join(tmp, manifestName), raw); err != nil {
		return err
	}
	if err := syncTree(tmp); err != nil {
		return err
	}
	if err := os.RemoveAll(path); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(parent)
}

func readManifest(path string) (manifest, error) {
	var m manifest
	raw, err := ReadFile(filepath.Join(path, manifestName), maxManifest)
	if err != nil {
		return m, err
	}
	if err := strictjson.Unmarshal(raw, &m); err != nil || m.Format != format || len(m.Files) > MaxFiles {
		return m, errInvalid
	}
	return m, nil
}

// Versions gives those of the copy at path, its files not read.
func Versions(path string) (from, to string, err error) {
	m, err := readManifest(path)
	return m.From, m.To, err
}

// Read gives the copy at path, checked whole; os.ErrNotExist without one.
func Read(path string) (Copy, error) {
	m, err := readManifest(path)
	if err != nil {
		return Copy{}, err
	}
	c := Copy{From: m.From, To: m.To, Files: map[string][]byte{}}
	for name, entry := range m.Files {
		if !validPath(name) || entry.Size < 0 || entry.Size > MaxFile {
			return Copy{}, errInvalid
		}
		data, err := ReadFile(filepath.Join(path, filesName, name), int64(entry.Size))
		if err != nil || len(data) != entry.Size || print(data) != entry.SHA256 {
			return Copy{}, errInvalid
		}
		c.Files[name] = data
	}
	return c, c.check()
}

// Remove removes the copy at path, if any: its manifest first, for one cut
// halfway never to be read as a copy.
func Remove(path string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := os.Remove(filepath.Join(path, manifestName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.RemoveAll(path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// Replace writes data at path in one go, on the disk when it returns; nil
// removes the file.
func Replace(path string, data []byte) error {
	dir := filepath.Dir(path)
	if data == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return syncDir(dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".state-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

// ReadVersion gives the version of the system that last wrote the state,
// from the file at path; os.ErrNotExist without one.
func ReadVersion(path string) (string, error) {
	data, err := ReadFile(path, 256)
	if err != nil {
		return "", err
	}
	version, ok := strings.CutSuffix(string(data), "\n")
	if !ok || !installmedia.ValidVersion(version) {
		return "", errInvalid
	}
	return version, nil
}

func WriteVersion(path, version string) error {
	if !installmedia.ValidVersion(version) {
		return errInvalid
	}
	return Replace(path, []byte(version+"\n"))
}

func writeNew(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}

func syncTree(dir string) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		return syncDir(path)
	})
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
