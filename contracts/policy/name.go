package policy

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxPublicName bounds the name of the computer, in characters.
const MaxPublicName = 64

// ValidatePublicName checks the name of the computer, the one its screens
// show and the network and the Bluetooth devices around see; never the
// islets (ARCHITECTURE.md 8). Empty, the neutral one, « Ordinateur ».
func ValidatePublicName(name string) error {
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > MaxPublicName || strings.TrimSpace(name) != name {
		return errors.New("nom d’ordinateur invalide")
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Co, unicode.Cs, unicode.Zl, unicode.Zp) {
			return errors.New("nom d’ordinateur invalide")
		}
	}
	return nil
}
