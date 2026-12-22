package desktop

import (
	"errors"
	"slices"

	"github.com/osixia/atoll/contracts/policy"
)

// hardwareOff are the kinds of hardware cut on this computer
// (ARCHITECTURE.md 10, « Modules Linux »), nil out of our ISO, where
// osixia-atoll-agent forbids their drivers with the modules named.
func (a *App) hardwareOff() *[]string {
	if !a.personsAddable() {
		return nil
	}
	kinds := slices.Clone(a.computer().HardwareOffKinds())
	if kinds == nil {
		kinds = []string{}
	}
	return &kinds
}

// HardwareOffLoaded reads, among the kinds cut, those whose driver is still
// loaded, until the computer restarts; only what the page shows, the
// rules being osixia-atoll-agent's.
func (p *API) HardwareOffLoaded() []string {
	loaded := []string{}
	kinds := p.app.hardwareOff()
	if kinds == nil || len(*kinds) == 0 {
		return loaded
	}
	modules := policy.LoadedModules(readBounded("/proc/modules"))
	for _, kind := range *kinds {
		if slices.ContainsFunc(policy.HardwareModules(kind), func(name string) bool { return modules[name] }) {
			loaded = append(loaded, kind)
		}
	}
	return loaded
}

// SetHardwareOff, in the administrator mode, cuts a kind of hardware or
// gives it back; osixia-atoll-agent checks the configuration again.
func (p *API) SetHardwareOff(kind string, off bool) error {
	if !slices.Contains(policy.HardwareKinds, kind) {
		return errors.New("Ce matériel est inconnu.")
	}
	return p.app.editComputer(func(c *policy.Computer) error {
		kinds := slices.DeleteFunc(slices.Clone(c.HardwareOffKinds()), func(k string) bool { return k == kind })
		if off {
			kinds = append(kinds, kind)
		}
		// Kept in the order of the page.
		slices.SortFunc(kinds, func(x, y string) int {
			return slices.Index(policy.HardwareKinds, x) - slices.Index(policy.HardwareKinds, y)
		})
		if len(kinds) == 0 {
			kinds = nil
		}
		c.HardwareOff = &policy.Setting[[]string]{Value: kinds, Imposed: true}
		return nil
	})
}
