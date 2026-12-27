package orgfile

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/regional"
	"google.golang.org/protobuf/proto"
)

// maxHardwareText bounds a text of the expected hardware, as
// contracts/enrollment.MaxDeviceText does what a computer says of itself.
const maxHardwareText = 128

var language = regexp.MustCompile(`^[a-z]{2,3}$`)

// validPlan checks the form of an installation plan (ARCHITECTURE.md 6.0,
// « Plan d’installation »), its unknown fields already refused. Whether
// the system installed has its language, time zone and keyboard is for the
// installer to check, before it writes anything.
func validPlan(p *enrollmentv1.InstallationPlan) bool {
	if proto.Size(p) == 0 {
		return false
	}
	if r := p.Regional; r != nil {
		layout, variant, hasVariant := strings.Cut(r.Keyboard, "+")
		if !language.MatchString(r.Language) || !strings.Contains(r.TimeZone, "/") || !regional.ValidTimeZone(r.TimeZone) ||
			!regional.ValidKeyboard(layout, variant) || hasVariant && variant == "" {
			return false
		}
	}
	if h := p.Hardware; h != nil {
		if h.Manufacturer == "" || h.Model == "" ||
			!hardwareText(h.Manufacturer) || !hardwareText(h.Model) || !hardwareText(h.SerialNumber) {
			return false
		}
	}
	if s := p.Source; s != nil {
		if _, err := policy.PlannedUpdateSource(s.Url, s.AuthorityDer); err != nil {
			return false
		}
	}
	return true
}

// hardwareText tells a text a computer can give of itself: bounded,
// printable, trimmed; any other would match no computer.
func hardwareText(s string) bool {
	return len(s) <= maxHardwareText && utf8.ValidString(s) && strings.TrimSpace(s) == s &&
		strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
