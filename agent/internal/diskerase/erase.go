package diskerase

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
)

// Disk is the disk erased. Its buffers are those of Buffer, aligned for a
// device read and written without cache.
type Disk interface {
	ReadAt(b []byte, off int64) (int, error)
	WriteAt(b []byte, off int64) (int, error)
	// Discard tells the disk that a range no longer serves; not every disk
	// knows how.
	Discard(off, size int64) error
	Sync() error
	Buffer(size int) ([]byte, error)
}

const (
	chunk = 4 << 20
	block = 4096
	// headerSize covers the header of a LUKS volume whatever its options:
	// its two copies of the metadata, 4 MiB each at most, and its key slots,
	// 128 MiB at most.
	headerSize = 160 << 20
	// sampleEvery is the distance between two places read again after a
	// range written over.
	sampleEvery = 1 << 30
	// maxBad is how many blocks may refuse to be written in a range before
	// the rest of it is given up: a disk that died would take days.
	maxBad = 4096
)

// ErrNotErased: something of the disk could not be written over.
var ErrNotErased = errors.New("not all erased")

type eraser struct {
	disk        Disk
	buf, read   []byte
	progress    func(done, total int64)
	done, total int64
}

// Run erases the disk of p, then says all that failed, if anything did.
// Data goes first, then what the TPM holds, by chip, and root only after
// them: until then the computer starts again on it and takes the erasing up
// from the plan. What fails stops nothing of what follows.
func Run(p Plan, disk Disk, chip func(), progress func(done, total int64)) error {
	if err := p.check(); err != nil {
		return err
	}
	e := &eraser{disk: disk, progress: progress}
	var err error
	if e.buf, err = disk.Buffer(chunk); err != nil {
		return err
	}
	if e.read, err = disk.Buffer(chunk); err != nil {
		return err
	}
	long := p.Long()
	order := map[Role]int{RoleData: 0, RoleOther: 1, RoleSwap: 2, RoleRoot: 3, RoleESP: 4}
	parts := slices.Clone(p.Parts)
	slices.SortStableFunc(parts, func(a, b Part) int { return order[a.Role] - order[b.Role] })
	parts = append(parts, gaps(p)...)
	for _, q := range parts {
		e.total += written(q, long)
	}
	e.progress(0, e.total)
	var failures []error
	for _, q := range parts {
		if q.Role == RoleRoot {
			chip()
		}
		if err := e.part(q, long); err != nil {
			failures = append(failures, fmt.Errorf("%s at %d: %w", q.Role, q.Offset, err))
		}
	}
	return errors.Join(failures...)
}

// gaps are the ranges outside the partitions, the tables included.
func gaps(p Plan) []Part {
	var out []Part
	at := int64(0)
	for _, q := range append(slices.SortedFunc(slices.Values(p.Parts), byOffset), Part{Offset: p.Size}) {
		if q.Offset > at {
			out = append(out, Part{Role: "outside", Offset: at, Size: q.Offset - at})
		}
		at = q.Offset + q.Size
	}
	return out
}

// onlyHeader tells whether destroying the start of q is enough: its keys,
// or a swap whose key is never kept, on a disk otherwise encrypted.
func onlyHeader(q Part, long bool) bool { return q.Keys || q.Role == RoleSwap && !long }

func written(q Part, long bool) int64 {
	if onlyHeader(q, long) {
		return min(q.Size, headerSize)
	}
	return q.Size
}

func (e *eraser) part(q Part, long bool) error {
	size := written(q, long)
	if !onlyHeader(q, long) {
		// The disk first forgets the whole range where it can, its spare
		// cells included as far as it does so; then it is written over.
		_ = e.disk.Discard(q.Offset, size)
		clear(e.buf)
		return errors.Join(e.write(q.Offset, size), e.verify(q.Offset, size, sampleEvery))
	}
	rand.Read(e.buf)
	err := errors.Join(e.write(q.Offset, size), e.verify(q.Offset, size, chunk))
	_ = e.disk.Discard(q.Offset, q.Size)
	return err
}

// write writes e.buf over a range, block by block where the disk refuses,
// then has the disk keep it.
func (e *eraser) write(off, size int64) error {
	bad := 0
	for at := off; at < off+size; {
		b := e.buf[:min(chunk, off+size-at)]
		if _, err := e.disk.WriteAt(b, at); err != nil {
			for i := 0; i < len(b); i += block {
				if _, err := e.disk.WriteAt(b[i:min(i+block, len(b))], at+int64(i)); err != nil {
					if bad++; bad >= maxBad {
						return fmt.Errorf("%w: the disk refuses to be written: %w", ErrNotErased, err)
					}
				}
			}
		}
		at += int64(len(b))
		e.done += int64(len(b))
		e.progress(e.done, e.total)
	}
	if err := e.disk.Sync(); err != nil {
		return fmt.Errorf("%w: %w", ErrNotErased, err)
	}
	if bad > 0 {
		return fmt.Errorf("%w: %d blocks refused", ErrNotErased, bad)
	}
	return nil
}

// verify reads a range again, a chunk every so many bytes and its end.
func (e *eraser) verify(off, size, every int64) error {
	same := func(at, n int64) error {
		if _, err := e.disk.ReadAt(e.read[:n], at); err != nil {
			return fmt.Errorf("%w: %w", ErrNotErased, err)
		}
		// Each chunk was written from the start of e.buf.
		if from := (at - off) % chunk; !bytes.Equal(e.read[:min(n, chunk-from)], e.buf[from:min(from+n, chunk)]) {
			return fmt.Errorf("%w: something else read at %d", ErrNotErased, at)
		}
		return nil
	}
	for at := off; at < off+size; at += every {
		if err := same(at, min(chunk, off+size-at)); err != nil {
			return err
		}
	}
	last := (size - 1) / chunk * chunk
	return same(off+last, size-last)
}
