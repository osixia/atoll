package mdmexchange

import (
	"strings"
	"unicode"
	"unicode/utf8"

	mdmexchangev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmexchange/v1"
	"github.com/osixia/atoll/contracts/policy"
)

const (
	// AssistanceID is the size of AssistanceRequest.id.
	AssistanceID = 16
	// MaxAssistanceText bounds AssistanceRequest.text, in characters.
	MaxAssistanceText = 1000
)

// CleanAssistance gives text, as a person typed or pasted it, in the form
// CheckAssistance accepts, its length aside: its lines, without the other
// control characters.
func CleanAssistance(text string) string {
	text = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\t", " ").Replace(strings.ToValidUTF8(text, ""))
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r != '\n' && unicode.IsControl(r) {
			return -1
		}
		return r
	}, text))
}

// CheckAssistance checks a request for assistance. Its text may still hold
// characters without a shape, or that turn the direction of writing, which
// some languages need: who shows it guards against them.
func CheckAssistance(r *mdmexchangev1.AssistanceRequest) error {
	if len(r.GetId()) != AssistanceID || !utf8.ValidString(r.Text) || utf8.RuneCountInString(r.Text) > MaxAssistanceText ||
		CleanAssistance(r.Text) != r.Text || policy.ValidatePublicName(r.ComputerName) != nil {
		return ErrInvalid
	}
	return nil
}
