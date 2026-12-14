// Package regional bounds the keyboard the host gives a guest
// (guestagent.v1.Regional): what the guest applies to the session of the
// person comes from the host, and is checked on both sides all the same.
package regional

import (
	"regexp"
	"strings"
	"time"
)

var (
	layout  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,15}$`)
	variant = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	zone    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9][A-Za-z0-9_+-]*){0,2}$`)
)

// ValidKeyboard tells an XKB layout and variant the guest may apply: names
// of a few lowercase letters, digits and dashes, as XKB has them, the
// variant possibly empty; nothing a command line or a setting could take
// for anything else.
func ValidKeyboard(l, v string) bool {
	return layout.MatchString(l) && (v == "" || variant.MatchString(v))
}

// ValidTimeZone tells an IANA time zone name the guest may apply, Europe/Paris
// or UTC: at most three parts of letters, digits, _, + and -, 64
// characters at most, no part that climbs. The guest also finds it under
// /usr/share/zoneinfo before applying it.
func ValidTimeZone(name string) bool {
	return len(name) <= 64 && zone.MatchString(name) && !strings.Contains(name, "..")
}

// Bounds of a time the guest accepts from the computer: never before 2025,
// as a clock of the computer gone back to 1970 would ask, nor past 2100.
var (
	MinTime = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	MaxTime = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
)

// ValidTime tells a time, in milliseconds since 1970, the guest may set its
// clock to.
func ValidTime(unixMillis int64) bool {
	return unixMillis >= MinTime.UnixMilli() && unixMillis < MaxTime.UnixMilli()
}
