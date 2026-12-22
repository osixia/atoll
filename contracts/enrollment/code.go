package enrollment

import (
	"crypto/sha256"
	"encoding/binary"
)

// CodeAlphabet are the characters of the code to compare: digits and
// capital letters, without those read one for another (0 and O, 1 and I),
// 32 of them, 5 bits each.
const CodeAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

// CodeLength is the number of characters of the code: 40 bits of the
// digest of the request.
const CodeLength = 8

// Code is the short code of a request, by the digest of its exact bytes
// (sha256), which the computer shows and the service of the organization
// compares before approving it (ARCHITECTURE.md 6.0, « Inscription hors
// ligne par clé USB »): its first 40 bits, 5 per character. It is no
// secret and proves nothing alone: it tells two requests apart for an
// operator, the response being bound to the whole digest.
func Code(requestDigest [sha256.Size]byte) string {
	var head [8]byte
	copy(head[3:], requestDigest[:5])
	bits := binary.BigEndian.Uint64(head[:])
	code := make([]byte, CodeLength)
	for i := CodeLength - 1; i >= 0; i-- {
		code[i] = CodeAlphabet[bits&31]
		bits >>= 5
	}
	return string(code)
}
