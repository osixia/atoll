package desktop

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The administrator code required goes into the configuration of the
// computer, the other settings kept; lifted, it says so explicitly, over
// a default of the MDM.
func TestSetAdminCodeRequired(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`), computer: []byte(`{"adminMinutes":{"value":5}}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	read := func() policy.Computer {
		c, err := policy.ParseComputer(agent.computer)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := api.SetAdminCodeRequired(true); err != nil {
		t.Fatal(err)
	}
	if c := read(); !c.AdminCodeRequiredOn() || c.AdminMinutes == nil || c.AdminMinutes.Value != 5 {
		t.Fatalf("required: %s", agent.computer)
	}
	if err := api.SetAdminCodeRequired(false); err != nil {
		t.Fatal(err)
	}
	if c := read(); c.AdminCodeRequiredOn() || c.AdminCodeRequired == nil {
		t.Fatalf("lifted: %s", agent.computer)
	}
}
