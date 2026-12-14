package desktop

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/preferences"
)

// The rules of the updates: the defaults, then those of the computer.
func TestUpdateRules(t *testing.T) {
	a := &App{Preferences: preferences.Load("")}
	if r := a.updateRules(); r.InstallDeferral != policy.DefaultUpdateDeferral || r.MaxAge != policy.DefaultUpdateMaxAge {
		t.Fatalf("defaults %+v", r)
	}
	a.setComputer(policy.Computer{UpdateMaxAge: &policy.Setting[int]{Value: 14, Imposed: true}, UpdateInstallDeferral: &policy.Setting[int]{Value: 3}})
	if r := a.updateRules(); r.MaxAge != 14 || r.InstallDeferral != 3 {
		t.Fatalf("given %+v", r)
	}
}
