package policy

import (
	"fmt"
	"regexp"
)

// The appearance (ARCHITECTURE.md 8.5, « Confort »):
// what the interface shows and applies itself, no decision of security,
// which the policy may impose or only propose, setting by setting; the
// person chooses the rest.

// Looks of the cards of the home page.
const (
	CardsAtoll = "atoll"
	CardsSober = "sober"
)

var (
	isletColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	isletIcon  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

func (p Policy) validateAppearance() error {
	if c := p.HomeCards; c != nil && c.Value != CardsAtoll && c.Value != CardsSober {
		return fmt.Errorf("cartes de l’accueil %q inconnues", c.Value)
	}
	for key, i := range p.Islets {
		if i.Color != nil && !isletColor.MatchString(i.Color.Value) {
			return fmt.Errorf("couleur de %s invalide : #rrggbb", key)
		}
		// The interface knows its icons: one it does not know is not shown.
		if i.Icon != nil && !isletIcon.MatchString(i.Icon.Value) {
			return fmt.Errorf("icône de %s invalide", key)
		}
	}
	return nil
}

// Imposed tells whether the policy imposes the setting s: the person may
// not change it.
func Imposed[T any](s *Setting[T], all bool) bool { return s != nil && (s.Imposed || all) }
