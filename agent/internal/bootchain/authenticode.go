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
	f, err := pe.NewFile(bytes.NewReader(image))
	if err != nil {
		return nil, err
	}
	if len(image) < 0x40 {
		return nil, errors.New("not a PE image")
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
		return nil, errors.New("no optional header")
	}
	checksum := opt + 64
	if count <= pe.IMAGE_DIRECTORY_ENTRY_SECURITY {
		return nil, errors.New("no entry of the certificate table")
	}
	certEntry := dirs + 8*pe.IMAGE_DIRECTORY_ENTRY_SECURITY
	if int(headers) > len(image) || certEntry+8 > int(headers) {
		return nil, errors.New("headers beyond the image")
	}
	certAt := int(binary.LittleEndian.Uint32(image[certEntry:]))
	certSize := int(binary.LittleEndian.Uint32(image[certEntry+4:]))
	end := len(image)
	if certSize != 0 {
		if certAt < int(headers) || certAt > len(image) || certSize > len(image)-certAt || certAt+certSize != len(image) {
			return nil, errors.New("certificate table not at the end of the image")
		}
		end = certAt
	}
	h := sha256.New()
	h.Write(image[:checksum])
	h.Write(image[checksum+4 : certEntry])
	h.Write(image[certEntry+8 : headers])
	sections := slices.Clone(f.Sections)
	slices.SortFunc(sections, func(a, b *pe.Section) int { return int(a.Offset) - int(b.Offset) })
	// What follows the sections starts, as EDK2 hashes it, at the count of
	// the bytes hashed so far.
	hashed, last := int(headers), int(headers)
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
