package input

import (
	"errors"
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The settings of the accessibility of the window of the start
// (ARCHITECTURE.md 10.8), by the names StartAccessibility.chosen and
// .imposed give them.
const (
	ScreenReader = "screenReader"
	VoiceSpeed   = "voiceSpeed"
	HighContrast = "highContrast"
)

var accessibilityKeys = []string{ScreenReader, VoiceSpeed, HighContrast}

// ErrImposed refuses a change of what the configuration of the computer
// imposes; ErrImposedByOrganization, of what its MDM locks.
var (
	ErrImposed               = errors.New("Réglé " + policy.SetByAdministrator + ".")
	ErrImposedByOrganization = errors.New("Réglé " + policy.SetByOrganization + ".")
)

// computerKeys are the settings of the configuration of the computer that
// give those of the window.
var computerKeys = map[string]string{ScreenReader: "startScreenReader", VoiceSpeed: "startVoiceSpeed", HighContrast: "startHighContrast"}

func validChosen(chosen []string) bool {
	for i, k := range chosen {
		if !slices.Contains(accessibilityKeys, k) || slices.Contains(chosen[:i], k) {
			return false
		}
	}
	return true
}

// pick is the value that applies: imposed, that of the configuration;
// else the one chosen on the window; else what it proposes; else the one
// kept.
func pick[T any](s *policy.Setting[T], all, chosen bool, kept T) (T, bool) {
	imposed := policy.Imposed(s, all)
	if s != nil && (imposed || !chosen) {
		return s.Value, imposed
	}
	return kept, false
}

// own are the values kept, the speed of Atoll without a valid one.
func own(kept *agentv1.StartAccessibility) *agentv1.StartAccessibility {
	speed := kept.GetVoiceSpeed()
	if !policy.ValidVoiceSpeed(int(speed)) {
		speed = policy.DefaultVoiceSpeed
	}
	return &agentv1.StartAccessibility{ScreenReader: kept.GetScreenReader(), VoiceSpeed: speed, HighContrast: kept.GetHighContrast(), Chosen: slices.Clone(kept.GetChosen())}
}

// Applied is what the window of the start applies, from what was kept and
// the configuration of the computer c, with what c imposes and whether the
// window plays the signature.
func Applied(kept *agentv1.StartAccessibility, c policy.Computer) *agentv1.StartAccessibility {
	k := own(kept)
	out := &agentv1.StartAccessibility{StartSoundOff: !c.StartSoundOn()}
	var imposed bool
	if out.ScreenReader, imposed = pick(c.StartScreenReader, c.Imposed, slices.Contains(k.Chosen, ScreenReader), k.ScreenReader); imposed {
		out.Imposed = append(out.Imposed, ScreenReader)
	}
	speed, imposed := pick(c.StartVoiceSpeed, c.Imposed, slices.Contains(k.Chosen, VoiceSpeed), int(k.VoiceSpeed))
	out.VoiceSpeed = uint32(speed)
	if imposed {
		out.Imposed = append(out.Imposed, VoiceSpeed)
	}
	if out.HighContrast, imposed = pick(c.StartHighContrast, c.Imposed, slices.Contains(k.Chosen, HighContrast), k.HighContrast); imposed {
		out.Imposed = append(out.Imposed, HighContrast)
	}
	for _, key := range out.Imposed {
		if c.Locked[computerKeys[key]] != "" {
			out.OrganizationImposed = append(out.OrganizationImposed, key)
		}
	}
	return out
}

// Merge is what to keep when asked is asked on the window: each value that
// changes from the one applied is chosen, refused when c imposes it.
func Merge(kept, asked *agentv1.StartAccessibility, c policy.Computer) (*agentv1.StartAccessibility, error) {
	now := Applied(kept, c)
	next := own(kept)
	change := func(key string, differs bool, set func()) error {
		if !differs {
			return nil
		}
		if slices.Contains(now.Imposed, key) {
			if slices.Contains(now.OrganizationImposed, key) {
				return ErrImposedByOrganization
			}
			return ErrImposed
		}
		set()
		if !slices.Contains(next.Chosen, key) {
			next.Chosen = append(next.Chosen, key)
		}
		return nil
	}
	if !policy.ValidVoiceSpeed(int(asked.GetVoiceSpeed())) {
		return nil, errors.New("Vitesse de la voix hors limites.")
	}
	for _, err := range []error{
		change(ScreenReader, asked.GetScreenReader() != now.ScreenReader, func() { next.ScreenReader = asked.GetScreenReader() }),
		change(VoiceSpeed, asked.GetVoiceSpeed() != now.VoiceSpeed, func() { next.VoiceSpeed = asked.GetVoiceSpeed() }),
		change(HighContrast, asked.GetHighContrast() != now.HighContrast, func() { next.HighContrast = asked.GetHighContrast() }),
	} {
		if err != nil {
			return nil, err
		}
	}
	return next, nil
}

// StartAccessibility returns what the window of the start applies now,
// with the configuration of the computer computer gives.
func (s *Store) StartAccessibility(computer func() policy.Computer) func() *agentv1.StartAccessibility {
	return func() *agentv1.StartAccessibility { return Applied(s.Get().Accessibility, computer()) }
}
