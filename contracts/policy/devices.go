package policy

import (
	"errors"

	"github.com/osixia/atoll/contracts/devices"
)

// The rules of the devices the policy gives every islet of the person
// (ARCHITECTURE.md 10.4), and those it gives one islet (Islet.DeviceRules):
// imposed or absent, read apart from the person's, who only blocks more. They
// alone let in a device Osixia Atoll does not recognize.

// DevicesNow is the rules the policy imposes on the devices of every islet.
func (p Policy) DevicesNow() devices.Rules {
	if !Imposed(p.DeviceRules, p.Imposed) {
		return nil
	}
	return p.DeviceRules.Value
}

func validateDevices(s *Setting[devices.Rules], all bool) error {
	if s == nil {
		return nil
	}
	if !Imposed(s, all) {
		return errors.New("les règles de périphériques de la politique sont imposées, jamais proposées")
	}
	return s.Value.Validate()
}
