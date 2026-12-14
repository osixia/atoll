package policy

import (
	"errors"
	"slices"
	"strings"

	"github.com/osixia/atoll/contracts/devices"
)

// The rules of the devices the policy gives the whole computer
// (ARCHITECTURE.md 10.4), in four parts set in the page Périphériques, each
// by its lock: the USB kinds turned off, the Bluetooth kinds turned off, the
// only devices accepted, the devices never accepted. Each is imposed or
// absent, in the person's policy: a floor the person's rules only harden, so
// that a computer that is not the person's can refuse keys, phones or a
// model.

// DevicesNow is the rules the policy imposes on the devices, nil for none.
func (p Policy) DevicesNow() *Setting[devices.Rules] {
	r, given := deviceParts(p.USBKindsOff, p.BluetoothKindsOff, p.AllowedDevices, p.DeniedDevices, p.Imposed)
	if !given {
		return nil
	}
	return &Setting[devices.Rules]{Value: r, Imposed: true}
}

var errDevices = errors.New("règles de périphériques de la politique invalides")

func (p Policy) validateDevices() error {
	return validateDeviceParts(p.USBKindsOff, p.BluetoothKindsOff, p.AllowedDevices, p.DeniedDevices, p.Imposed)
}

// validateDeviceParts checks the four parts of rules of devices, of the
// computer or of an islet: imposed only, kinds of their bus, identities
// valid, the rules they make valid.
func validateDeviceParts(usbOff, bluetoothOff *Setting[[]string], allowed, denied *Setting[[]devices.Ref], all bool) error {
	for bus, s := range map[string]*Setting[[]string]{devices.BusUSB: usbOff, devices.BusBluetooth: bluetoothOff} {
		if s == nil {
			continue
		}
		if !Imposed(s, all) {
			return errors.New("les règles de périphériques de la politique sont imposées, jamais proposées")
		}
		for i, k := range s.Value {
			if !strings.HasPrefix(k, bus+"/") || slices.Contains(s.Value[:i], k) {
				return errDevices
			}
		}
	}
	for _, s := range []*Setting[[]devices.Ref]{allowed, denied} {
		if s == nil {
			continue
		}
		if !Imposed(s, all) {
			return errors.New("les règles de périphériques de la politique sont imposées, jamais proposées")
		}
		for _, ref := range s.Value {
			if !devices.ValidIdentity(ref.Bus, ref.Identity) {
				return errDevices
			}
		}
	}
	if r, given := deviceParts(usbOff, bluetoothOff, allowed, denied, all); given {
		return r.Validate()
	}
	return nil
}

// deviceParts makes the rules of the four parts, given when one is.
func deviceParts(usbOff, bluetoothOff *Setting[[]string], allowed, denied *Setting[[]devices.Ref], all bool) (r devices.Rules, given bool) {
	if s := usbOff; Imposed(s, all) {
		r.Off, given = append(r.Off, s.Value...), true
	}
	if s := bluetoothOff; Imposed(s, all) {
		r.Off, given = append(r.Off, s.Value...), true
	}
	if s := allowed; Imposed(s, all) {
		r.Allow, given = slices.Clone(s.Value), true
	}
	if s := denied; Imposed(s, all) {
		r.Deny, given = slices.Clone(s.Value), true
	}
	return r, given
}
