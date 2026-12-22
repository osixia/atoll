package desktop

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The secure journal goes into the configuration of the computer, the
// other settings kept; off, it says so explicitly, over a default of the
// MDM.
func TestSetSecureJournal(t *testing.T) {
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
	if err := api.SetSecureJournal(true); err != nil {
		t.Fatal(err)
	}
	if c := read(); !c.SecureJournalOn() || c.AdminMinutes == nil || c.AdminMinutes.Value != 5 {
		t.Fatalf("on: %s", agent.computer)
	}
	if err := api.SetSecureJournal(false); err != nil {
		t.Fatal(err)
	}
	if c := read(); c.SecureJournalOn() || c.SecureJournal == nil {
		t.Fatalf("off: %s", agent.computer)
	}
}
