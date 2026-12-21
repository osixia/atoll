package desktop

import (
	"context"
	"errors"
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The accessibility of the window of the start, before a person is chosen
// (ARCHITECTURE.md 10.8), on the page Paramètres avancés › Ordinateur: the
// screen reader, its speed and the high contrast, as on the window, each
// imposed by its lock in the configuration of the computer; and whether the
// window plays the signature. osixia-atoll-agent applies them and refuses to change
// what is imposed.

// StartAccessibility is what the window of the start applies.
type StartAccessibility struct {
	ScreenReader bool                   `json:"screenReader"`
	VoiceSpeed   int                    `json:"voiceSpeed"`
	HighContrast bool                   `json:"highContrast"`
	Sound        bool                   `json:"sound"`
	Imposed      StartAccessibilityLock `json:"imposed"`
}

// StartAccessibilityLock tells which the configuration imposes.
type StartAccessibilityLock struct {
	ScreenReader bool `json:"screenReader"`
	VoiceSpeed   bool `json:"voiceSpeed"`
	HighContrast bool `json:"highContrast"`
}

// startAccessibilityNow is what osixia-atoll-agent applies, nil before it said.
func (a *App) startAccessibilityNow() *StartAccessibility {
	s := a.startAccessibility()
	if s == nil {
		return nil
	}
	return &StartAccessibility{ScreenReader: s.ScreenReader, VoiceSpeed: int(s.VoiceSpeed), HighContrast: s.HighContrast, Sound: !s.StartSoundOff,
		Imposed: StartAccessibilityLock{ScreenReader: slices.Contains(s.Imposed, "screenReader"), VoiceSpeed: slices.Contains(s.Imposed, "voiceSpeed"), HighContrast: slices.Contains(s.Imposed, "highContrast")}}
}

var errStartUnknown = errors.New("Réglage de l’écran de démarrage inconnu.")

// SetStartAccessibility changes them as on the window: kept for the
// computer, what is imposed refused by osixia-atoll-agent.
func (p *API) SetStartAccessibility(screenReader bool, voiceSpeed int, highContrast bool) error {
	a := p.app
	if a.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), inputTimeout)
	defer cancel()
	return a.Agent.SetInput(ctx, &agentv1.InputSettings{Accessibility: &agentv1.StartAccessibility{ScreenReader: screenReader, VoiceSpeed: uint32(voiceSpeed), HighContrast: highContrast}})
}

// FixStartAccessibility, in the administrator mode, imposes one of them as
// it applies now, or gives it back to the window.
func (p *API) FixStartAccessibility(name string, imposed bool) error {
	now := p.app.startAccessibilityNow()
	if now == nil {
		return errNoAgent
	}
	return p.app.editComputer(func(c *policy.Computer) error {
		switch name {
		case "screenReader":
			c.StartScreenReader = imposedAs(now.ScreenReader, imposed)
		case "voiceSpeed":
			c.StartVoiceSpeed = imposedAs(now.VoiceSpeed, imposed)
		case "highContrast":
			c.StartHighContrast = imposedAs(now.HighContrast, imposed)
		default:
			return errStartUnknown
		}
		return nil
	})
}

func imposedAs[T any](value T, imposed bool) *policy.Setting[T] {
	if !imposed {
		return nil
	}
	return &policy.Setting[T]{Value: value, Imposed: true}
}

// SetStartSound, in the administrator mode, lets the window of the start
// play the signature, or not.
func (p *API) SetStartSound(on bool) error {
	return p.app.editComputer(func(c *policy.Computer) error {
		c.StartSound = imposedAs(false, !on)
		return nil
	})
}

// StartOff is the wait of the start screen left alone before the computer
// turns off (ARCHITECTURE.md 6.0.1, « Écran laissé seul »), in minutes, and
// its choices; on our ISO only, where osixia-atoll-agent applies it.
type StartOff struct {
	Minutes int   `json:"minutes"`
	Choices []int `json:"choices"`
}

func (a *App) startOff() *StartOff {
	if !a.personsAddable() {
		return nil
	}
	return &StartOff{Minutes: a.computer().StartOff(), Choices: policy.StartScreenOffChoices}
}

// SetComputerStartOff, in the administrator mode, sets the wait of the
// start screen left alone; osixia-atoll-agent refuses a value not offered.
func (p *API) SetComputerStartOff(minutes int) error {
	if !slices.Contains(policy.StartScreenOffChoices, minutes) {
		return errBatteryRule
	}
	return p.app.editComputer(func(c *policy.Computer) error {
		c.StartScreenOff = &policy.Setting[int]{Value: minutes, Imposed: true}
		return nil
	})
}
