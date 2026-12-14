package policy

import (
	"fmt"
	"math"
	"regexp"
	"slices"
)

// ScreenOffChoices are the delays before the screens turn off, in minutes,
// 0 for never: those the page Énergie offers.
var ScreenOffChoices = []int{1, 2, 5, 10, 15, 30, 0}

// Settings of the computer the interface applies itself (ARCHITECTURE.md
// 8.5, « Confort »), no decision of security, which the policy
// may impose or only propose: a computer prepared for a person with a
// handicap comes with its mouse and its keyboard already set.

// KeyboardRepeat is the repeat of a held key: on or off, its delay and its
// rate, one setting.
type KeyboardRepeat struct {
	Repeat bool `json:"repeat"`
	Delay  int  `json:"delay"`
	Rate   int  `json:"rate"`
}

var (
	keyboardLayout = regexp.MustCompile(`^[a-z]{2,8}(\+[a-z0-9_-]{1,32})?$`)
	powerProfile   = regexp.MustCompile(`^[a-z][a-z-]{0,31}$`)
)

func (p Policy) validateComputer() error {
	if l := p.KeyboardLayout; l != nil && !keyboardLayout.MatchString(l.Value) {
		return fmt.Errorf("disposition du clavier invalide")
	}
	if r := p.KeyboardRepeat; r != nil && (r.Value.Delay < 150 || r.Value.Delay > 2000 || r.Value.Rate < 5 || r.Value.Rate > 60) {
		return fmt.Errorf("répétition du clavier invalide")
	}
	if m := p.PointerSpeed; m != nil && (math.IsNaN(m.Value) || m.Value < -1 || m.Value > 1) {
		return fmt.Errorf("souris invalide : vitesse de -1 à 1")
	}
	if o := p.ScreenOff; o != nil && !slices.Contains(ScreenOffChoices, o.Value) {
		return fmt.Errorf("délai d’extinction de l’écran invalide")
	}
	if e := p.PowerProfile; e != nil && !powerProfile.MatchString(e.Value) {
		return fmt.Errorf("profil d’énergie invalide")
	}
	return nil
}
