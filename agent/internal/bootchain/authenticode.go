package bootchain

import (
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"errors"
	"slices"
)

// Authenticode is the SHA-256 of a PE image as the firmware computes it to
// compare it with db and dbx (« Windows Authenticode Portable Executable
// Signature Format »): the headers without the checksum nor the entry of
// the certificate table, the sections in the order of their place in the
// file, then what follows them, the certificate table aside. Refused,
// never guessed, when the image is not laid out as the format says.
func Authenticode(image []byte) ([]byte, error) {
	f, l, err := layoutOf(image)
	if err != nil {
		return nil, err
	}
	end := len(image)
	if l.certSize != 0 {
		end = l.certAt
	}
	h := sha256.New()
	h.Write(image[:l.checksum])
	h.Write(image[l.checksum+4 : l.certEntry])
	h.Write(image[l.certEntry+8 : l.headers])
	sections := slices.Clone(f.Sections)
	slices.SortFunc(sections, func(a, b *pe.Section) int { return int(a.Offset) - int(b.Offset) })
	// What follows the sections starts, as EDK2 hashes it, at the count of
	// the bytes hashed so far.
	hashed, last := l.headers, l.headers
	for _, s := range sections {
		if s.Size == 0 {
			continue
		}
		at, n := int(s.Offset), int(s.Size)
		if at < last || n > end-at {
			return nil, errors.New("sections overlap or go beyond the image")
		}
		h.Write(image[at : at+n])
		hashed += n
		last = at + n
	}
	if hashed < end {
		h.Write(image[hashed:end])
	}
	return h.Sum(nil), nil
}

// layout is where a PE image keeps what Authenticode leaves aside: the
// checksum, the entry of the certificate table and the table itself, at the
// end of the image.
type layout struct {
	headers, checksum, certEntry, certAt, certSize int
}

func layoutOf(image []byte) (*pe.File, layout, error) {
	f, err := pe.NewFile(bytes.NewReader(image))
	if err != nil {
		return nil, layout{}, err
	}
	if len(image) < 0x40 {
		return nil, layout{}, errors.New("not a PE image")
	}
	opt := int(binary.LittleEndian.Uint32(image[0x3c:])) + 4 + 20
	var headers uint32
	var dirs int
	var count uint32
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		headers, dirs, count = h.SizeOfHeaders, opt+96, h.NumberOfRvaAndSizes
	case *pe.OptionalHeader64:
		headers, dirs, count = h.SizeOfHeaders, opt+112, h.NumberOfRvaAndSizes
	default:
		return nil, layout{}, errors.New("no optional header")
	}
	if count <= pe.IMAGE_DIRECTORY_ENTRY_SECURITY {
		return nil, layout{}, errors.New("no entry of the certificate table")
	}
	l := layout{headers: int(headers), checksum: opt + 64, certEntry: dirs + 8*pe.IMAGE_DIRECTORY_ENTRY_SECURITY}
	if l.headers > len(image) || l.certEntry+8 > l.headers {
		return nil, layout{}, errors.New("headers beyond the image")
	}
	l.certAt = int(binary.LittleEndian.Uint32(image[l.certEntry:]))
	l.certSize = int(binary.LittleEndian.Uint32(image[l.certEntry+4:]))
	if l.certSize != 0 && (l.certAt < l.headers || l.certAt > len(image) || l.certSize > len(image)-l.certAt || l.certAt+l.certSize != len(image)) {
		return nil, layout{}, errors.New("certificate table not at the end of the image")
	}
	return f, l, nil
}

// Signature is the one Authenticode signature of a PE image, the PKCS #7
// SignedData of its certificate table; an image signed twice, or not at
// all, has none.
func Signature(image []byte) ([]byte, error) {
	_, l, err := layoutOf(image)
	if err != nil {
		return nil, err
	}
	size := l.certSize
	if size < 8 {
		return nil, errors.New("image not signed")
	}
	table := image[l.certAt:]
	n := int64(binary.LittleEndian.Uint32(table))
	if n <= 8 || n > int64(size) || int64(size)-n > 7 || len(bytes.Trim(table[n:], "\x00")) != 0 ||
		binary.LittleEndian.Uint16(table[4:]) != 0x200 || binary.LittleEndian.Uint16(table[6:]) != 2 {
		return nil, errors.New("not one PKCS #7 signature")
	}
	return table[8:n], nil
}
