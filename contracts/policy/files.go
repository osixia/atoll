package policy

import (
	"regexp"
	"strings"
)

// Files of the policy (ARCHITECTURE.md 8): what does not fit in it, a
// picture, is referred to by the print of its content, "sha256:" and 64
// hexadecimal digits. osixia-atoll-agent keeps each file beside the policy and
// refuses a policy whose files it does not have; a MDM, or a policy carried
// on a key, gives them with it, the print in the policy vouching for each.

// MaxFile bounds a file of the policy.
const MaxFile = 16 << 20

const printPrefix = "sha256:"

var filePrint = regexp.MustCompile(`^[0-9a-f]{64}$`)

// FilePrint gives the print in hexadecimal of a reference "sha256:…",
// false for anything else.
func FilePrint(ref string) (string, bool) {
	hex, ok := strings.CutPrefix(ref, printPrefix)
	return hex, ok && filePrint.MatchString(hex)
}

// ValidFilePrint tells a print in hexadecimal, as a file is kept under.
func ValidFilePrint(hex string) bool { return filePrint.MatchString(hex) }

// FileRef is the reference to the file of print hex.
func FileRef(hex string) string { return printPrefix + hex }

// Files are the prints of the files the policy refers to: none now, the
// background being the organisation's; the islets exported will be
// (ARCHITECTURE.md 8.6).
func (p Policy) Files() []string { return nil }

// Files are the prints of the files the organisation refers to: its
// background.
func (o Organization) Files() []string {
	if hex, ok := FilePrint(o.Background); ok {
		return []string{hex}
	}
	return nil
}
