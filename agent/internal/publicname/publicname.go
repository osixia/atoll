// Package publicname is the public name of the computer (ARCHITECTURE.md
// 8): the one the network and the Bluetooth devices around see, unlike its
// private name, shown on its screens only. The interface gives it; osixia-atoll-agent
// checks it strictly, derives its forms and keeps it, so that it applies
// from the start, before the interface.
package publicname

import (
	"errors"
	"strings"

	"unicode"
	"unicode/utf8"
)

// Max bounds the name, in characters; a host name label is 63 at most.
const (
	Max         = 64
	maxHostname = 63
)

// Neutral is the Bluetooth name of a computer without a name: it tells
// neither the person, nor the organisation, nor that Osixia Atoll runs.
const Neutral = "Ordinateur"

// ErrInvalid refuses a name the interface should never give.
var ErrInvalid = errors.New("Choisissez un nom de 64 caractères au plus.")

// Validate checks a name: valid text, trimmed, bounded, without control or
// formatting characters, which could hide another name. Empty is the
// neutral name.
func Validate(name string) error {
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > Max || strings.TrimSpace(name) != name {
		return ErrInvalid
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Co, unicode.Cs, unicode.Zl, unicode.Zp) {
			return ErrInvalid
		}
	}
	return nil
}

// maxBluetooth bounds a Bluetooth name, in bytes (its specification).
const maxBluetooth = 248

// Bluetooth is the name the Bluetooth devices around see: the name itself,
// cut to what Bluetooth carries, or Neutral.
func Bluetooth(name string) string {
	if name == "" {
		return Neutral
	}
	for len(name) > maxBluetooth {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return name
}

// latin spells the accented letters of the Latin alphabet without accent,
// for the host name.
var latin = map[rune]string{
	'à': "a", 'á': "a", 'â': "a", 'ã': "a", 'ä': "a", 'å': "a", 'æ': "ae", 'ç': "c",
	'è': "e", 'é': "e", 'ê': "e", 'ë': "e", 'ì': "i", 'í': "i", 'î': "i", 'ï': "i",
	'ñ': "n", 'ò': "o", 'ó': "o", 'ô': "o", 'õ': "o", 'ö': "o", 'ø': "o", 'œ': "oe",
	'ù': "u", 'ú': "u", 'û': "u", 'ü': "u", 'ý': "y", 'ÿ': "y", 'ß': "ss",
}

// Hostname is the name the network sees, given in DHCP: a host name label of
// lower case letters, digits and hyphens, the other characters becoming
// hyphens, none at its ends; empty when nothing remains, and then the
// computer gives no name, as before.
func Hostname(name string) string {
	var b strings.Builder
	hyphen := false
	for _, r := range strings.ToLower(name) {
		s := string(r)
		if l, ok := latin[r]; ok {
			s = l
		} else if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			s = "-"
		}
		if s == "-" {
			if b.Len() > 0 && !hyphen {
				b.WriteByte('-')
			}
			hyphen = true
			continue
		}
		b.WriteString(s)
		hyphen = false
	}
	out := strings.TrimRight(b.String(), "-")
	if len(out) > maxHostname {
		out = strings.TrimRight(out[:maxHostname], "-")
	}
	return out
}

// ValidHostname checks a host name label as Hostname gives it, for the VM
// that receives it.
func ValidHostname(h string) bool {
	if len(h) > maxHostname || strings.HasPrefix(h, "-") || strings.HasSuffix(h, "-") {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}
