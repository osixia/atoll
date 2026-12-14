package policy

import (
	"fmt"
	"slices"
)

// The start screen left alone (ARCHITECTURE.md 6.0.1, « Écran laissé
// seul »): on our ISO, with no Osixia Atoll session open, the computer turns
// off after these minutes without a key or a click on it, the last one
// told. It is the computer's, set by its administrator or its
// organisation; osixia-atoll-agent applies it.

// StartScreenOffChoices are the minutes the start screen waits; no « never »:
// a computer forgotten on it would stay on.
var StartScreenOffChoices = []int{5, 10, 15, 30, 60, 120}

// DefaultStartScreenOff is the wait without a configuration.
const DefaultStartScreenOff = 15

// StartOff gives the minutes the start screen of p waits.
func (p Computer) StartOff() int {
	if p.StartScreenOff != nil {
		return p.StartScreenOff.Value
	}
	return DefaultStartScreenOff
}

func (p Computer) validateStartOff() error {
	if s := p.StartScreenOff; s != nil && !slices.Contains(StartScreenOffChoices, s.Value) {
		return fmt.Errorf("délai d’extinction de l’écran de démarrage invalide : %d min", s.Value)
	}
	return nil
}
