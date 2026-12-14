package policy

import (
	"errors"
	"fmt"
	"slices"
)

// The vault of the person (ARCHITECTURE.md 6.0.1): their space in an image
// LUKS2 that opens with their secret. Optional: imposed, the space opens
// only with it; otherwise the interface offers it at the first start, and
// the person may say « Pas maintenant » and choose it later.

// VaultNow tells whether the policy requires the vault, and whether the
// interface offers it at the first start: always, unless proposed off.
func (p Policy) VaultNow() (required, offered bool) {
	s := p.Vault
	if s == nil {
		return false, true
	}
	if Imposed(s, p.Imposed) {
		return s.Value, s.Value
	}
	return false, s.Value
}

// WelcomeShown tells whether the first start shows its welcome: unless the
// policy turns it off.
func (p Policy) WelcomeShown() bool { return p.Welcome == nil || p.Welcome.Value }

func (p Policy) validateVault() error {
	if s := p.Vault; s != nil && !s.Value && Imposed(s, p.Imposed) {
		return errors.New("le coffre de la personne s’impose, il ne s’interdit pas")
	}
	if s := p.PINMin; s != nil && !slices.Contains(PINMinChoices, s.Value) {
		return fmt.Errorf("longueur minimale du PIN invalide : %d", s.Value)
	}
	if s := p.CodeMin; s != nil && !slices.Contains(CodeMinChoices, s.Value) {
		return fmt.Errorf("longueur minimale du code invalide : %d", s.Value)
	}
	return nil
}

// The form of a new code of unlocking (ARCHITECTURE.md 6.0.1, « Forme du
// code de déverrouillage »): its fewest characters, of any kind, for a PIN
// the TPM keeps (and the code given to a security key without one) and for
// a long code, which the disk alone lets try without limit; the policy
// gives them, proposed or imposed alike, the person never chooses a
// minimum. They hold for a new code alone: one already chosen stays.

// PINMinChoices and CodeMinChoices are the minimums the policy may give.
var (
	PINMinChoices  = []int{4, 6, 8}
	CodeMinChoices = []int{8, 12, 16}
)

// The minimums without a policy.
const (
	DefaultPINMin  = 6
	DefaultCodeMin = 12
)

// CodeRules are the fewest characters of a new PIN and of a new long code.
func (p Policy) CodeRules() (pin, code int) {
	pin, code = DefaultPINMin, DefaultCodeMin
	if p.PINMin != nil {
		pin = p.PINMin.Value
	}
	if p.CodeMin != nil {
		code = p.CodeMin.Value
	}
	return pin, code
}

// SecurityKeyRequired tells whether the policy leaves the security key alone
// to choose as the code of unlocking: imposed on.
func (p Policy) SecurityKeyRequired() bool {
	s := p.SecurityKey
	return s != nil && s.Value && Imposed(s, p.Imposed)
}
