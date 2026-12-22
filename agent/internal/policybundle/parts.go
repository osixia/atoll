package policybundle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// MaxSealedFile bounds a file of an export as it is on the key, sealed.
const MaxSealedFile = 16<<20 + 64

// PartKind is how a file of an export folder is checked while it is
// copied.
type PartKind int

const (
	// PartFile is a whole file, read and opened by its print.
	PartFile PartKind = iota
	// PartHeader is the header of a person exported with an activation
	// code, read whole and checked by its print.
	PartHeader
	// PartStream is a stream of Size bytes exactly, opened as the import
	// opens it: the print and the Stored size of what it holds.
	PartStream
	// PartSealed is the sealed part of a person, of Size bytes exactly,
	// which her code alone opens.
	PartSealed
)

// Part is a file of an export folder but its manifest, by Name.
type Part struct {
	Name, Print  string
	Size, Stored int64
	Kind         PartKind
}

// Bound is the most the part takes.
func (p Part) Bound() int64 {
	switch p.Kind {
	case PartFile:
		return MaxSealedFile
	case PartHeader:
		return MaxFile
	}
	return p.Size
}

// StreamSize is the size of the stream of stored bytes, sealed.
func (b *Bundle) StreamSize(stored int64) int64 {
	overhead := int64(5)
	if b.Protected {
		overhead += 28
	}
	return stored + ((stored+ChunkSize-1)/ChunkSize+1)*overhead
}

// Parts are the files of the export of b but its manifest, as the import
// reads them: those of its configurations, the disks of its islets and the
// data of each person, or the sealed part of one exported with an
// activation code. A name given twice, as a file of a person and the disk
// of an islet, holds the same.
func (b *Bundle) Parts() ([]Part, error) {
	parts := map[string]Part{}
	add := func(p Part) error {
		if !policy.ValidFilePrint(p.Print) || p.Kind >= PartStream && p.Size <= 0 {
			return errors.New("export: a file not valid")
		}
		if q, ok := parts[p.Name]; ok && q != p {
			return errors.New("export: a file named twice")
		}
		parts[p.Name] = p
		return nil
	}
	stream := func(print string, stored int64) error {
		return add(Part{Name: print + ".stream", Print: print, Size: b.StreamSize(stored), Stored: stored, Kind: PartStream})
	}
	for _, print := range b.Files {
		if err := add(Part{Name: print + FileExt, Print: print, Kind: PartFile}); err != nil {
			return nil, err
		}
	}
	for _, im := range b.Archive.Images {
		m, err := isletfile.ParseManifest(im.Manifest)
		if err != nil {
			return nil, err
		}
		if err := stream(m.Disk.SHA256, m.Disk.Size); err != nil {
			return nil, err
		}
	}
	for _, person := range b.Archive.People {
		if v := person.Activation; v != nil {
			if err := add(Part{Name: v.Header + PersonExt, Print: v.Header, Kind: PartHeader}); err != nil {
				return nil, err
			}
			for _, s := range v.Streams {
				if err := add(Part{Name: s.Name + SealedExt, Print: s.Name, Size: s.Size, Kind: PartSealed}); err != nil {
					return nil, err
				}
			}
			continue
		}
		for _, f := range person.Files {
			if err := stream(f.Print, f.StoredSize()); err != nil {
				return nil, err
			}
		}
	}
	list := make([]Part, 0, len(parts))
	for _, p := range parts {
		list = append(list, p)
	}
	return list, nil
}

// PartsSize is the size of the streams and sealed parts of parts, those
// whose size the manifest gives: what a copy counts its progress in.
func PartsSize(parts []Part) int64 {
	var total int64
	for _, p := range parts {
		if p.Kind >= PartStream {
			total += p.Size
		}
	}
	return total
}

// CopyPart copies p, read from from, to to, checked as p says, refused
// short, long or altered: a whole file read whole, at most its bound, then
// checked; a stream opened as it is copied. counted, when given, is told
// the bytes of a stream or a sealed part written, as they are.
func (b *Bundle) CopyPart(p Part, from io.Reader, to io.Writer, counted func(int64)) error {
	from = io.LimitReader(from, p.Bound()+1)
	if p.Kind == PartFile || p.Kind == PartHeader {
		data, err := io.ReadAll(from)
		if err != nil {
			return err
		}
		if int64(len(data)) > p.Bound() {
			return errors.New("larger than the export allows")
		}
		if p.Kind == PartFile {
			if _, err := b.OpenFile(p.Print, data); err != nil {
				return err
			}
		} else if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != p.Print {
			return errors.New("not the one the export names")
		}
		_, err = to.Write(data)
		return err
	}
	w := &countingWriter{w: to, counted: counted}
	var err error
	if p.Kind == PartStream {
		err = b.OpenStream(p.Print, p.Stored, io.TeeReader(from, w), io.Discard)
	} else {
		_, err = io.Copy(w, from)
	}
	if err != nil {
		return err
	}
	if w.n != p.Size {
		return fmt.Errorf("%d bytes, not those of the export", w.n)
	}
	return nil
}

type countingWriter struct {
	w       io.Writer
	n       int64
	counted func(int64)
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	if c.counted != nil && n > 0 {
		c.counted(int64(n))
	}
	return n, err
}

// Progress turns bytes copied into a percent of total, told to report only
// when it grows by a whole percent: a hundred times at most.
type Progress struct {
	total, done int64
	last        int
	report      func(int)
}

// NewProgress tells report 0 at once.
func NewProgress(total int64, report func(int)) *Progress {
	report(0)
	return &Progress{total: total, report: report}
}

// Add counts n bytes more.
func (p *Progress) Add(n int64) {
	p.done += n
	if p.total <= 0 {
		return
	}
	percent := int(min(100, p.done*100/p.total))
	if percent > p.last {
		p.last = percent
		p.report(percent)
	}
}
