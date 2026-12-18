package preferences

import (
	"errors"
	"slices"
)

// The settings of the appearance the person may choose over what the policy
// proposes (ARCHITECTURE.md 8): once she chose one, the proposal no longer
// applies to it.
const (
	ChosenBatteryPercentage = "batteryPercentage"
	ChosenWavesHidden       = "wavesHidden"
	ChosenWavesStill        = "wavesStill"
	ChosenHomeCards         = "homeCards"
	ChosenBackground        = "background"
	ChosenVoiceEnhancement  = "voiceEnhancement"
	ChosenReducedUSBAudio   = "reducedUsbAudio"
	ChosenScreenOff         = "screenOff"
	ChosenDefaultIslet      = "defaultIslet"
	ChosenAskDevices        = "askDevices"
	// The accessibility (desktop accessibility.go), kept in the preferences.
	ChosenScreenReader = "screenReader"
	ChosenVoiceSpeed   = "screenReaderSpeed"
	ChosenHighContrast = "highContrast"
	ChosenStartupSound = "startupSound"
)

// InputKeys are the options of the keyboard, mouse and touchpad, each chosen on
// its own (desktop input_policy.go).
var InputKeys = []string{
	"keyboardLayout", "keyboardRepeat", "pointerLeftHanded", "pointerSpeed", "naturalScroll", "pointerAcceleration",
	"touchpadTapToClick", "touchpadDisableWhileTyping", "touchpadDisableWithMouse",
}

var appearanceKeys = append([]string{ChosenBatteryPercentage, ChosenWavesHidden, ChosenWavesStill, ChosenHomeCards, ChosenBackground, ChosenVoiceEnhancement, ChosenReducedUSBAudio, ChosenScreenOff, ChosenDefaultIslet, ChosenAskDevices, ChosenScreenReader, ChosenVoiceSpeed, ChosenHighContrast, ChosenStartupSound}, InputKeys...)

// Chosen tells whether the person chose the setting key herself.
func (s *Store) Chosen(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.values.Chosen, key)
}

// choose marks key chosen; the caller holds s.mu.
func (s *Store) choose(key string) {
	if !slices.Contains(s.values.Chosen, key) {
		s.values.Chosen = append(s.values.Chosen, key)
	}
}

// MarkChosen keeps that the person chose the setting key herself, for the
// settings kept outside the preferences (keyboard, mouse, night mode,
// profile of energy, voice).
func (s *Store) MarkChosen(key string) error {
	if !slices.Contains(appearanceKeys, key) {
		return errors.New("Réglage inconnu.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.values.Chosen, key) {
		return nil
	}
	s.choose(key)
	if err := s.save(); err != nil {
		return errors.New("Le réglage est appliqué mais n’a pas pu être enregistré.")
	}
	return nil
}
