package desktop

import (
	"errors"

	"github.com/osixia/atoll/contracts/policy"
)

// The ordinary settings of the computer the administrator sets in their
// page (ARCHITECTURE.md 8.2): in the administrator
// mode, the switch writes its value in the policy, as its
// default, proposed; the lock beside it imposes it, or proposes it again.
// No decision of security: osixia-atoll-agent accepts the change in the
// administrator mode only, and the interface applies the value.

var errUnknownSetting = errors.New("Ce réglage n’existe pas.")

// fixedSetting is an ordinary setting of the computer, true or false: its
// place in the policy, its value now, how it applies.
type fixedSetting struct {
	field   func(*policy.Policy) **policy.Setting[bool]
	current func(*API) (bool, error)
	apply   func(*API, bool) error
}

var fixedSettings = map[string]fixedSetting{
	"optimizeOnBattery": {
		field: func(p *policy.Policy) **policy.Setting[bool] { return &p.OptimizeOnBattery },
		current: func(p *API) (bool, error) {
			b := p.app.batteryNow()
			if b.UsualProfile == "" {
				return false, errNoPower
			}
			if b.PolicyOptimization != nil {
				return *b.PolicyOptimization, nil
			}
			return b.OptimizeOnBattery, nil
		},
		// The agent applies both energy settings on a change of policy.
		apply: func(*API, bool) error { return nil },
	},
	"voiceEnhancement": {
		field: func(p *policy.Policy) **policy.Setting[bool] { return &p.VoiceEnhancement },
		current: func(p *API) (bool, error) {
			if c := p.app.Sound; c != nil && c.Capture != nil {
				return c.Capture.Voice(), nil
			}
			return false, errors.New("L’amélioration de la voix n’est pas disponible ici.")
		},
		apply: (*API).setVoiceEnhancement,
	},
	"batteryPercentage": {
		field:   func(p *policy.Policy) **policy.Setting[bool] { return &p.BatteryPercentage },
		current: func(p *API) (bool, error) { return p.app.batteryPercentage(), nil },
		apply:   (*API).setBatteryPercentage,
	},
	// The accessibility (accessibility.go): an organisation turns the reader
	// on for whoever needs it.
	"screenReader": {
		field:   func(p *policy.Policy) **policy.Setting[bool] { return &p.ScreenReader },
		current: func(p *API) (bool, error) { return p.app.screenReader(), nil },
		apply:   func(p *API, on bool) error { return p.app.setScreenReader(on) },
	},
	"highContrast": {
		field:   func(p *policy.Policy) **policy.Setting[bool] { return &p.HighContrast },
		current: func(p *API) (bool, error) { return p.app.highContrast(), nil },
		apply:   func(p *API, on bool) error { return p.app.setHighContrast(on) },
	},
	"startupSound": {
		field:   func(p *policy.Policy) **policy.Setting[bool] { return &p.StartupSound },
		current: func(p *API) (bool, error) { return p.app.startupSound(), nil },
		apply:   (*API).setStartupSound,
	},
	"askDevices": {
		field:   func(p *policy.Policy) **policy.Setting[bool] { return &p.AskDevices },
		current: func(p *API) (bool, error) { return p.app.askDevices(), nil },
		apply:   (*API).setAskDevices,
	},
	"reducedUsbAudio": {
		field: func(p *policy.Policy) **policy.Setting[bool] { return &p.ReducedUSBAudio },
		current: func(p *API) (bool, error) {
			if a := p.app.Audio; a != nil && a.USBPriority != nil && a.USBPriority.Current().Available {
				return a.USBPriority.Current().Enabled, nil
			}
			return false, errors.New("Ce réglage n’est pas disponible ici.")
		},
		apply: (*API).setUSBPriorityReduced,
	},
}

// SetPolicySetting, in the administrator mode, gives the setting name the
// value on this computer and in its policy: imposed if it was, proposed
// otherwise, the default of the person.
func (p *API) SetPolicySetting(name string, value bool) error {
	s, ok := fixedSettings[name]
	if !ok {
		return errUnknownSetting
	}
	if err := p.app.editPolicy(func(c *policy.Policy) error {
		f := s.field(c)
		*f = &policy.Setting[bool]{Value: value, Imposed: *f != nil && (*f).Imposed}
		return nil
	}); err != nil {
		return err
	}
	// Applied here even when the person had chosen hers: the
	// administrator sets this computer.
	return s.apply(p, value)
}

// FixPolicySetting, in the administrator mode, imposes the setting name
// with its value now, or proposes it only, still the default: one of
// fixedSettings, or an option of the keyboard or the mouse (input_policy.go).
func (p *API) FixPolicySetting(name string, imposed bool) error {
	if done, err := p.fixInput(name, imposed); done {
		return err
	}
	if done, err := p.fixAppearance(name, imposed); done {
		return err
	}
	if done, err := p.fixAccessibility(name, imposed); done {
		return err
	}
	if name == "publicPlace" {
		return p.app.editPolicy(func(c *policy.Policy) error {
			c.PublicPlace = &policy.Setting[string]{Value: c.PublicMode(""), Imposed: imposed}
			return nil
		})
	}
	if name == "lend" {
		return p.app.editPolicy(func(c *policy.Policy) error {
			c.Lend = &policy.Setting[policy.Lend]{Value: policy.LendOf(c.Lend), Imposed: imposed}
			return nil
		})
	}
	if name == "defaultIslet" {
		return p.fixDefaultIslet(imposed)
	}
	if name == "screenOff" {
		if p.app.Display == nil {
			return errNoDisplay
		}
		now := p.app.Display.Current().ScreenOff
		return p.app.editPolicy(func(c *policy.Policy) error {
			c.ScreenOff = &policy.Setting[int]{Value: now, Imposed: imposed}
			return nil
		})
	}
	if d, public, ok := policy.LockDelayOf(name); ok {
		return p.fixLockDelay(d, public, imposed)
	}
	if name == "powerProfile" {
		if p.app.Power == nil {
			return errNoPower
		}
		b := p.app.batteryNow()
		now := b.UsualProfile
		if now == "" {
			return errNoPower
		}
		return p.app.editPolicy(func(c *policy.Policy) error {
			if b.PolicyProfile != "" {
				now = b.PolicyProfile
			}
			c.PowerProfile = &policy.Setting[string]{Value: now, Imposed: imposed}
			return nil
		})
	}
	s, ok := fixedSettings[name]
	if !ok {
		return errUnknownSetting
	}
	value, err := s.current(p)
	if err != nil {
		return err
	}
	return p.app.editPolicy(func(c *policy.Policy) error {
		*s.field(c) = &policy.Setting[bool]{Value: value, Imposed: imposed}
		return nil
	})
}

var errNoPower = errors.New("Le profil d’énergie ne se règle pas ici.")

// SetPolicyPowerProfile, in the administrator mode, gives this computer
// the profile of energy id, and its policy as its default, imposed if it
// was.
func (p *API) SetPolicyPowerProfile(id string) error {
	if p.app.Power == nil {
		return errNoPower
	}
	return p.app.editPolicy(func(c *policy.Policy) error {
		c.PowerProfile = &policy.Setting[string]{Value: id, Imposed: c.PowerProfile != nil && c.PowerProfile.Imposed}
		return nil
	})
}

var errNoDisplay = errors.New("L’extinction de l’écran ne se règle pas ici.")

// SetPolicyScreenOff, in the administrator mode, gives this computer the
// minutes before its screens turn off, and its policy as its default.
func (p *API) SetPolicyScreenOff(minutes int) error {
	if p.app.Display == nil {
		return errNoDisplay
	}
	if err := p.app.editPolicy(func(c *policy.Policy) error {
		c.ScreenOff = &policy.Setting[int]{Value: minutes, Imposed: c.ScreenOff != nil && c.ScreenOff.Imposed}
		return nil
	}); err != nil {
		return err
	}
	return p.app.Display.SetScreenOff(minutes)
}

// Changing the lock keeps the policy value, even with a shorter personal delay.
func (p *API) fixLockDelay(d policy.LockDelay, public, imposed bool) error {
	return p.app.editPolicy(func(c *policy.Policy) error {
		*c.LockDelaySetting(d, public) = &policy.Setting[int]{Value: policyDelay(c, d, public), Imposed: imposed}
		return nil
	})
}
