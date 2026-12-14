package desktop

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/speech"
)

// Proposed, the accessibility applies until the person chooses hers, even
// the same value; imposed, it is the policy's and is not changed.
func TestAccessibilityOfThePolicy(t *testing.T) {
	a := &App{Preferences: preferences.Load("")}
	a.setPolicy(policy.Policy{
		ScreenReader:      &policy.Setting[bool]{Value: true},
		ScreenReaderSpeed: &policy.Setting[int]{Value: 150},
		StartupSound:      &policy.Setting[bool]{Value: false, Imposed: true},
	})
	if !a.screenReader() || a.voiceSettings() != (speech.Settings{Speed: 150}) || a.startupSound() || a.highContrast() {
		t.Fatalf("given: reader %t, %+v, sound %t", a.screenReader(), a.voiceSettings(), a.startupSound())
	}
	// Imposed: refused before anything is said.
	if NewAPI(a).SetStartupSound(true) != errImposed {
		t.Fatal("changed against the policy")
	}
	// The person turns the proposed reader off: hers from now on, though
	// her own value was already off.
	if err := a.Preferences.SetScreenReader(false); err != nil || a.screenReader() {
		t.Fatal("a proposed reader kept over the person's choice")
	}
	if err := a.Preferences.SetVoiceSpeed(100); err != nil || a.readerSpeed() != 100 {
		t.Fatal("a proposed speed kept over the person's choice")
	}
	if r := a.accessibilityImposed(); r.ScreenReader || r.VoiceSpeed || !r.StartupSound {
		t.Fatalf("for the interface: %+v", r)
	}
	// Imposed on every setting the policy gives.
	a.setPolicy(policy.Policy{Imposed: true, ScreenReader: &policy.Setting[bool]{Value: true}})
	if !a.screenReader() || a.SetScreenReader(false) != errImposed {
		t.Fatal("the reader of a policy imposed whole was changed")
	}
}
