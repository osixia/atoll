package desktop

import (
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/speech"
)

// The accessibility as the policy bounds it (ARCHITECTURE.md 10.8): the
// screen reader, its voice and its speed, the high contrast and the sound at
// the start, as the appearance (appearance.go): imposed, its value; else the
// person's once she chose it; else what it proposes; else her own. So an
// organisation turns the reader on for whoever needs it from the first
// start, without anyone seeing the screen. No decision of security: the
// interface applies it. A person who never chose the reader, its speed or
// the contrast, and whom the policy gives none, has those of the window of
// the start, the computer's (cmd/osixia-atoll-ui vault.go).

func (a *App) screenReader() bool {
	p := a.policy()
	chosen := a.Preferences.Chosen(preferences.ChosenScreenReader)
	mine := a.Preferences.ScreenReader()
	if s := a.startAccessibility(); s != nil && !chosen {
		mine = s.ScreenReader
	}
	return given(p.ScreenReader, p.Imposed, chosen, mine)
}

func (a *App) highContrast() bool {
	p := a.policy()
	chosen := a.Preferences.Chosen(preferences.ChosenHighContrast)
	mine := a.Preferences.HighContrast()
	if s := a.startAccessibility(); s != nil && !chosen {
		mine = s.HighContrast
	}
	return given(p.HighContrast, p.Imposed, chosen, mine)
}

// startAccessibility is what the computer keeps for the window of the
// start, nil before osixia-atoll-agent said it or without it.
func (a *App) startAccessibility() *agentv1.StartAccessibility {
	if a.Agent == nil {
		return nil
	}
	return a.Agent.Input().GetAccessibility()
}

func (a *App) startupSound() bool {
	p := a.policy()
	return given(p.StartupSound, p.Imposed, a.Preferences.Chosen(preferences.ChosenStartupSound), a.Preferences.StartupSound())
}

func (a *App) readerSpeed() int {
	p := a.policy()
	chosen := a.Preferences.Chosen(preferences.ChosenVoiceSpeed)
	mine := a.Preferences.VoiceSpeed()
	if s := a.startAccessibility(); s != nil && !chosen && policy.ValidVoiceSpeed(int(s.VoiceSpeed)) {
		mine = int(s.VoiceSpeed)
	}
	return given(p.ScreenReaderSpeed, p.Imposed, chosen, mine)
}

// voiceSettings are the settings of the voice of the screen reader now.
func (a *App) voiceSettings() speech.Settings {
	return speech.Settings{Speed: a.readerSpeed()}
}

// AccessibilityImposed tells, for the interface, which of them the policy
// imposes: their controls greyed, said so.
type AccessibilityImposed struct {
	ScreenReader bool `json:"screenReader"`
	VoiceSpeed   bool `json:"voiceSpeed"`
	HighContrast bool `json:"highContrast"`
	StartupSound bool `json:"startupSound"`
}

func (a *App) accessibilityImposed() AccessibilityImposed {
	p := a.policy()
	return AccessibilityImposed{ScreenReader: policy.Imposed(p.ScreenReader, p.Imposed), VoiceSpeed: policy.Imposed(p.ScreenReaderSpeed, p.Imposed), HighContrast: policy.Imposed(p.HighContrast, p.Imposed), StartupSound: policy.Imposed(p.StartupSound, p.Imposed)}
}

// applyAccessibilityPolicy follows a change of the policy: the voice takes
// its settings, and goes when the reader is off. The page reads the rest
// with the state.
func (a *App) applyAccessibilityPolicy() {
	a.mu.Lock()
	v := a.voice
	a.mu.Unlock()
	if v == nil {
		return
	}
	if !a.screenReader() {
		a.closeVoice()
		return
	}
	v.Set(a.voiceSettings())
}

// fixAccessibility, in the administrator mode, imposes the voice or the
// speed of the screen reader as they are now, or proposes them only; false
// when name is neither. The reader, the contrast and the sound at the start
// are ordinary settings (fixed.go).
func (p *API) fixAccessibility(name string, imposed bool) (bool, error) {
	a := p.app
	switch name {
	case "screenReaderSpeed":
		speed := a.readerSpeed()
		return true, a.editPolicy(func(c *policy.Policy) error {
			c.ScreenReaderSpeed = &policy.Setting[int]{Value: speed, Imposed: imposed}
			return nil
		})
	}
	return false, nil
}
