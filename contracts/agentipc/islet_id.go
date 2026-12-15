package agentipc

import "regexp"

// IsletIDPattern is the identifier osixia-atoll-agent draws for an islet
// added (ARCHITECTURE.md 12.10, « Liste tenue par l’agent »): islet- then
// 8 lowercase letters and digits, never given again. Unanchored, for the
// patterns that embed it.
const IsletIDPattern = `islet-[a-z0-9]{8}`

// IsletIDPrefix starts the identifier of every islet added.
const IsletIDPrefix = "islet-"

// IsletIDLength is the number of characters drawn after IsletIDPrefix.
const IsletIDLength = 8

var isletID = regexp.MustCompile(`^` + IsletIDPattern + `$`)

// ValidIsletID tells whether id has the form of an islet added.
func ValidIsletID(id string) bool { return isletID.MatchString(id) }
