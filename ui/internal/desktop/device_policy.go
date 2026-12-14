package desktop

import (
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The rules of the devices the policy imposes on the whole computer
// (contracts/policy devices.go), set in the advanced settings of the page
// Périphériques, a lock beside each of their four parts: closed, the part
// as it is now is imposed, greyed for everyone; open, it is the person's
// again, as it was. osixia-atoll-agent accepts the change in the administrator mode
// only, and keeps the person's rules within them.

// DevicePolicy is, for the interface, each part the policy imposes, absent
// when it does not.
type DevicePolicy struct {
	USBKindsOff       *[]string             `json:"usbKindsOff,omitempty"`
	BluetoothKindsOff *[]string             `json:"bluetoothKindsOff,omitempty"`
	Allowed           *[]settings.DeviceRef `json:"allowed,omitempty"`
	Denied            *[]settings.DeviceRef `json:"denied,omitempty"`
}

func imposedPart[T any](s *policy.Setting[T], all bool) *T {
	if !policy.Imposed(s, all) {
		return nil
	}
	v := s.Value
	return &v
}

func (a *App) devicePolicy() DevicePolicy {
	p := a.policy()
	return DevicePolicy{USBKindsOff: imposedPart(p.USBKindsOff, p.Imposed), BluetoothKindsOff: imposedPart(p.BluetoothKindsOff, p.Imposed),
		Allowed: imposedPart(p.AllowedDevices, p.Imposed), Denied: imposedPart(p.DeniedDevices, p.Imposed)}
}

// withinPolicy hardens the rules of every islet by those the policy
// imposes, which osixia-atoll-agent refuses them to loosen: a policy received
// from elsewhere does not block the person's changes.
func (a *App) withinPolicy(r settings.Rules) settings.Rules {
	if given := a.policy().DevicesNow(); given != nil {
		return given.Value.Harden(r)
	}
	return r
}

var errUnknownPart = errors.New("Cette partie des règles des périphériques n’existe pas.")

// FixDeviceRules, in the administrator mode, imposes the part of the rules
// of every islet as they are now (usbKinds, bluetoothKinds, allowed,
// denied), or gives it back to the person.
func (p *API) FixDeviceRules(part string, imposed bool) error {
	now := p.app.withinPolicy(p.app.stationRules())
	kinds := func(bus string) []string {
		return slices.DeleteFunc(slices.Clone(now.Off), func(k string) bool { return !strings.HasPrefix(k, bus+"/") })
	}
	refs := func(list []settings.DeviceRef) []settings.DeviceRef {
		if list == nil {
			return []settings.DeviceRef{}
		}
		return slices.Clone(list)
	}
	return p.app.editPolicy(func(c *policy.Policy) error {
		switch part {
		case "usbKinds":
			c.USBKindsOff = fixed(kinds(settings.BusUSB), imposed)
		case "bluetoothKinds":
			c.BluetoothKindsOff = fixed(kinds(settings.BusBluetooth), imposed)
		case "allowed":
			c.AllowedDevices = fixed(refs(now.Allow), imposed)
		case "denied":
			c.DeniedDevices = fixed(refs(now.Deny), imposed)
		default:
			return errUnknownPart
		}
		return nil
	})
}

// fixed is v imposed, or nothing.
func fixed[T any](v T, imposed bool) *policy.Setting[T] {
	if !imposed {
		return nil
	}
	return &policy.Setting[T]{Value: v, Imposed: true}
}

// SetIsolation, in the administrator mode, imposes on this computer the
// group (network, devices) apart on its VMs, isolated, or on the computer,
// the basic protection; or, not imposed, leaves it free. osixia-atoll-agent then
// keeps its functions there.
func (p *API) SetIsolation(group string, imposed, isolated bool) error {
	if _, ok := policy.ProtectionGroups[group]; !ok {
		return errors.New("Cette protection n’existe pas.")
	}
	return p.app.editComputer(func(c *policy.Computer) error {
		now := map[string]bool{}
		if c.Isolation != nil {
			maps.Copy(now, c.Isolation.Value)
		}
		delete(now, group)
		if imposed {
			now[group] = isolated
		}
		c.Isolation = nil
		if len(now) > 0 {
			c.Isolation = &policy.Setting[map[string]bool]{Value: now, Imposed: true}
		}
		return nil
	})
}
