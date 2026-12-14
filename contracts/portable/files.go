// Package portable defines bounded portable file metadata, including sparse
// extents. Only allocated bytes travel; hole placement is authenticated with
// the manifest, independently of the source file system's allocation layout.
package portable

import (
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxFiles = 4096
const MaxRanges = 4096
const MaxBytes int64 = 8 << 40

var ErrInvalid = errors.New("Un fichier de cet export n’est pas pris en charge.")

type Range struct {
	Offset int64 `json:"offset"`
	Length int64 `json:"length"`
}
type File struct {
	Path    string  `json:"path"`
	Print   string  `json:"print"`
	Size    int64   `json:"size"`
	Sparse  bool    `json:"sparse,omitempty"`
	Extents []Range `json:"extents,omitempty"`
}

func ValidPath(name string) bool {
	return utf8.ValidString(name) && !strings.ContainsFunc(name, unicode.IsControl) && name != "" && len(name) <= 1024 && !path.IsAbs(name) && path.Clean(name) == name && !strings.ContainsAny(name, "\\\x00") && name != "." && name != ".." && !strings.HasPrefix(name, "../") && len(strings.Split(name, "/")) <= 32
}
func Validate(files []File) error {
	if len(files) > MaxFiles {
		return ErrInvalid
	}
	seen := map[string]bool{}
	var total int64
	ranges := 0
	for _, f := range files {
		raw, err := hex.DecodeString(f.Print)
		if !ValidPath(f.Path) || len(raw) != 32 || err != nil || strings.ToLower(f.Print) != f.Print || f.Size < 0 || f.Size > MaxBytes || seen[f.Path] || len(f.Extents) > MaxRanges || !f.Sparse && len(f.Extents) > 0 {
			return ErrInvalid
		}
		end := int64(0)
		for _, r := range f.Extents {
			if r.Offset < end || r.Length <= 0 || r.Offset > f.Size-r.Length {
				return ErrInvalid
			}
			end = r.Offset + r.Length
		}
		ranges += len(f.Extents)
		if ranges > 4*MaxRanges {
			return ErrInvalid
		}
		seen[f.Path] = true
		total += f.Size
		if total > MaxBytes {
			return ErrInvalid
		}
	}
	for name := range seen {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if seen[parent] {
				return ErrInvalid
			}
		}
	}
	return nil
}
func (f File) StoredSize() int64 {
	if !f.Sparse {
		return f.Size
	}
	var n int64
	for _, r := range f.Extents {
		n += r.Length
	}
	return n
}
func (f File) Reader(input io.ReaderAt) io.Reader {
	if !f.Sparse {
		return io.NewSectionReader(input, 0, f.Size)
	}
	parts := make([]io.Reader, 0, len(f.Extents))
	for _, r := range f.Extents {
		parts = append(parts, io.NewSectionReader(input, r.Offset, r.Length))
	}
	return io.MultiReader(parts...)
}

type SparseWriter struct {
	file        *os.File
	description File
	index       int
	at          int64
	written     int64
}

func NewWriter(file *os.File, description File) *SparseWriter {
	return &SparseWriter{file: file, description: description}
}
func (w *SparseWriter) Write(p []byte) (int, error) {
	if !w.description.Sparse {
		n, err := w.file.Write(p)
		w.written += int64(n)
		return n, err
	}
	done := 0
	for len(p) > 0 {
		if w.index >= len(w.description.Extents) {
			return done, io.ErrShortWrite
		}
		r := w.description.Extents[w.index]
		n := int(min(int64(len(p)), r.Length-w.at))
		written, err := w.file.WriteAt(p[:n], r.Offset+w.at)
		done += written
		w.written += int64(written)
		w.at += int64(written)
		if err != nil {
			return done, err
		}
		if written != n {
			return done, io.ErrShortWrite
		}
		p = p[n:]
		if w.at == r.Length {
			w.index++
			w.at = 0
		}
	}
	return done, nil
}
func (w *SparseWriter) Finish() error {
	if w.written != w.description.StoredSize() {
		return io.ErrShortWrite
	}
	if err := w.file.Truncate(w.description.Size); err != nil {
		return err
	}
	return w.file.Sync()
}
