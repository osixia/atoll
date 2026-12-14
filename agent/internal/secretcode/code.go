// Package secretcode supplies independently drawn 120-bit human-readable
// codes for recovery, activation and exports. Only the format is shared.
package secretcode

import (
	"crypto/rand"
	"strings"
)

const Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
const Length = 24

func New() (string, error) {
	b := make([]byte, Length)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = Alphabet[b[i]%32]
	}
	return string(b), nil
}
func Normalize(typed string) (string, bool) {
	if len(typed) > 256 {
		return "", false
	}
	var b strings.Builder
	for _, r := range strings.ToUpper(typed) {
		switch r {
		case ' ', '-', '\t':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if !strings.ContainsRune(Alphabet, r) {
			return "", false
		}
		b.WriteRune(r)
	}
	return b.String(), b.Len() == Length
}
