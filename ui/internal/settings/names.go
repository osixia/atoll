package settings

import (
	"strings"
	"unicode"
)

// maxName bounds a name shown, in characters.
const maxName = 64

// Characters that show nothing and are of no use in a name, though no control
// nor format: fillers of Hangul, the blank of Braille, variation selectors.
var blanks = &unicode.RangeTable{
	R16: []unicode.Range16{{Lo: 0x034f, Hi: 0x034f, Stride: 1}, {Lo: 0x115f, Hi: 0x1160, Stride: 1}, {Lo: 0x17b4, Hi: 0x17b5, Stride: 1},
		{Lo: 0x2800, Hi: 0x2800, Stride: 1}, {Lo: 0x3164, Hi: 0x3164, Stride: 1}, {Lo: 0xfe00, Hi: 0xfe0f, Stride: 1}, {Lo: 0xffa0, Hi: 0xffa0, Stride: 1}},
}

// DisplayName is a name a network or a device gives itself, as the person
// reads it: it may hold anything, to imitate what the interface says or another
// name. Without what shows nothing or moves the text (control and format
// characters, direction marks, joiners), on one line and bounded; fallback when
// nothing is left. The identifier of what it names does not change.
func DisplayName(name, fallback string) string {
	name = strings.Map(func(r rune) rune {
		switch {
		case r == unicode.ReplacementChar:
			return '?'
		case unicode.IsSpace(r):
			return ' '
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs, unicode.Zl, unicode.Zp, blanks):
			return -1
		}
		return r
	}, strings.ToValidUTF8(name, "?"))
	name = strings.Join(strings.Fields(name), " ")
	if name == "" {
		return fallback
	}
	if runes := []rune(name); len(runes) > maxName {
		return strings.TrimSpace(string(runes[:maxName-1])) + "…"
	}
	return name
}

// otherNetwork marks a network that reads like another without being it.
const otherNetwork = " (autre réseau)"

// MarkLookalikes tells apart the networks that read alike: different names
// to the card, one of them imitating the other. The saved one keeps its name.
func MarkLookalikes(networks []Network, saved []SavedNetwork) {
	count := map[string]int{}
	for _, n := range networks {
		count[n.Name]++
	}
	for _, s := range saved {
		if !hasNetwork(networks, s.ID) {
			count[s.Name]++
		}
	}
	for i := range networks {
		if !networks[i].Saved && count[networks[i].Name] > 1 {
			networks[i].Name += otherNetwork
		}
	}
}

func hasNetwork(networks []Network, id string) bool {
	for _, n := range networks {
		if n.ID == id {
			return true
		}
	}
	return false
}
