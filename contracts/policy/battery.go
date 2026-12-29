package policy

import (
	"fmt"
	"slices"
)

// The thresholds of the battery of the computer (ARCHITECTURE.md 10.3): the
// charge, in percent, at which the person is told to plug it in, and the one
// at which it turns off by itself before being empty. They are the
// computer's, set by its administrator, the same for every person;
// osixia-atoll-agent applies them.

// BatteryWarningChoices are the charges at which the battery is low.
var BatteryWarningChoices = []int{10, 15, 20, 25, 30}

// BatteryShutdownChoices are the charges at which the computer turns off.
var BatteryShutdownChoices = []int{3, 5, 7, 10}

// The thresholds without a configuration.
const (
	DefaultBatteryWarning  = 20
	DefaultBatteryShutdown = 10
)

// BatteryRules are the thresholds in force, the defaults for those the
// configuration does not give.
type BatteryRules struct {
	Warning  int `json:"warning"`
	Shutdown int `json:"shutdown"`
}

// Battery gives the thresholds of the computer p: those it gives, else the
// defaults.
func (p Computer) Battery() BatteryRules {
	rules := BatteryRules{Warning: DefaultBatteryWarning, Shutdown: DefaultBatteryShutdown}
	if p.BatteryWarning != nil {
		rules.Warning = p.BatteryWarning.Value
	}
	if p.BatteryShutdown != nil {
		rules.Shutdown = p.BatteryShutdown.Value
	} else if rules.Shutdown >= rules.Warning {
		// The default stays under a warning set as low: the choice below.
		for _, choice := range BatteryShutdownChoices {
			if choice < rules.Warning {
				rules.Shutdown = choice
			}
		}
	}
	return rules
}

// The thresholds, by name.
const (
	RuleBatteryWarning  = "batteryWarning"
	RuleBatteryShutdown = "batteryShutdown"
)

// BatteryRule gives the setting of the threshold name in p, and its choices;
// nil choices for a threshold unknown.
func (p *Computer) BatteryRule(name string) (**Setting[int], []int) {
	switch name {
	case RuleBatteryWarning:
		return &p.BatteryWarning, BatteryWarningChoices
	case RuleBatteryShutdown:
		return &p.BatteryShutdown, BatteryShutdownChoices
	}
	return nil, nil
}

func (p Computer) validateBattery() error {
	if s := p.BatteryWarning; s != nil && !slices.Contains(BatteryWarningChoices, s.Value) {
		return fmt.Errorf("seuil de batterie faible invalide : %d %%", s.Value)
	}
	if s := p.BatteryShutdown; s != nil && !slices.Contains(BatteryShutdownChoices, s.Value) {
		return fmt.Errorf("seuil d’extinction de la batterie invalide : %d %%", s.Value)
	}
	// The computer turns off below the warning, never at it: the person is
	// told first.
	if rules := p.Battery(); rules.Shutdown >= rules.Warning {
		return fmt.Errorf("l’extinction (%d %%) doit être sous l’alerte de batterie faible (%d %%)", rules.Shutdown, rules.Warning)
	}
	return nil
}
