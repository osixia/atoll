package desktop

import (
	"errors"
	"slices"

	"github.com/osixia/atoll/contracts/policy"
)

// The form of a new code of unlocking the policy of the person gives
// (ARCHITECTURE.md 6.0.1, « Forme du code de déverrouillage »): its fewest
// characters, for a PIN and for a long code, and the security key imposed.
// The administrator sets them on the page Protection; osixia-atoll-agent applies
// them, the interface only shows them.

// CodeRules are those of the person open, with their choices.
type CodeRules struct {
	PINMin      int   `json:"pinMin"`
	CodeMin     int   `json:"codeMin"`
	PINChoices  []int `json:"pinChoices"`
	CodeChoices []int `json:"codeChoices"`
	// SecurityKey: imposed by the policy.
	SecurityKey bool `json:"securityKey"`
}

func (a *App) codeRules() CodeRules {
	p := a.policy()
	pin, code := p.CodeRules()
	return CodeRules{PINMin: pin, CodeMin: code, PINChoices: policy.PINMinChoices, CodeChoices: policy.CodeMinChoices, SecurityKey: p.SecurityKeyRequired()}
}

var errCodeRule = errors.New("Cette valeur n’est pas proposée.")

// SetPolicyCodeMin, in the administrator mode, sets the fewest characters of
// a new PIN (kind "pin") or of a new long code (kind "code") in the policy
// of the person, imposed; the default removes it.
func (p *API) SetPolicyCodeMin(kind string, characters int) error {
	return p.app.editPolicy(func(c *policy.Policy) error {
		setting, choices, fallback := &c.PINMin, policy.PINMinChoices, policy.DefaultPINMin
		switch kind {
		case "pin":
		case "code":
			setting, choices, fallback = &c.CodeMin, policy.CodeMinChoices, policy.DefaultCodeMin
		default:
			return errCodeRule
		}
		if !slices.Contains(choices, characters) {
			return errCodeRule
		}
		*setting = &policy.Setting[int]{Value: characters, Imposed: true}
		if characters == fallback {
			*setting = nil
		}
		return nil
	})
}
