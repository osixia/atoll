package system

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

// No driver of the hardware the configuration of the computer cuts is one
// our ISO loads before the lock, nor a USB host driver: cutting it never
// takes a function from Atoll (ARCHITECTURE.md 10, « Modules Linux »).
func TestHardwareModulesNotNeeded(t *testing.T) {
	needed := map[string]bool{}
	for _, m := range append(append([]string{}, bootModules...), HostUSBDrivers...) {
		needed[moduleKey(m)] = true
	}
	for _, m := range processorModules {
		needed[m.Module] = true
	}
	for _, kind := range policy.HardwareKinds {
		for _, m := range policy.HardwareModules(kind) {
			if needed[moduleKey(m)] {
				t.Errorf("%s: %s is loaded before the lock", kind, m)
			}
		}
	}
}
