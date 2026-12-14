package policy

import "fmt"

// The accessibility (ARCHITECTURE.md 10.8): the screen reader and its speed, the high contrast and the sound signature at the start, which
// the policy may impose or only propose, so that whoever needs them has them
// from the first start, without seeing the screen to turn them on. What the
// interface applies itself, no decision of security.

// The speeds of the screen reader, in percent of the natural pace of its
// voice, by steps.
const (
	MinVoiceSpeed     = 80
	MaxVoiceSpeed     = 200
	VoiceSpeedStep    = 10
	DefaultVoiceSpeed = 100
)

// ValidVoiceSpeed tells whether speed is one of those offered.
func ValidVoiceSpeed(speed int) bool {
	return speed >= MinVoiceSpeed && speed <= MaxVoiceSpeed && speed%VoiceSpeedStep == 0
}

func (p Policy) validateAccessibility() error {
	if s := p.ScreenReaderSpeed; s != nil && !ValidVoiceSpeed(s.Value) {
		return fmt.Errorf("vitesse du lecteur d’écran %d invalide : de %d à %d, par %d", s.Value, MinVoiceSpeed, MaxVoiceSpeed, VoiceSpeedStep)
	}
	return nil
}
