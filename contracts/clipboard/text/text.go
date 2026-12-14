// Package text validates bounded clipboard text without importing the local
// host API or its HTTP client into the confined relay.
package text

import (
	"errors"
	"time"
	"unicode"
	"unicode/utf8"
)

const MaxText = 64 << 10
const MaxFrame = MaxText + 64
const Lifetime = time.Minute
const Timeout = 5 * time.Second

func Check(b []byte) error {
	if len(b) == 0 || len(b) > MaxText || !utf8.Valid(b) {
		return errors.New("Texte vide, trop long ou non reconnu (64 ko au plus).")
	}
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		b = b[size:]
		if (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') || r == '\u061c' || r == '\u200e' || r == '\u200f' || r >= '\u202a' && r <= '\u202e' || r >= '\u2066' && r <= '\u2069' {
			return errors.New("Ce texte contient des caractères invisibles non autorisés.")
		}
	}
	return nil
}
