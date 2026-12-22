package desktop

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The retention of the journal goes into the configuration of the
// computer, the other settings kept; a value not offered never leaves.
func TestSetJournalRetention(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`), computer: []byte(`{"adminMinutes":{"value":5}}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent, a.Settings = preferences.Load(""), &agentclient.Client{IPC: agent}, newRadios()
	api := &API{app: a}
	if err := api.SetJournalRetention(90); err != nil {
		t.Fatal(err)
	}
	c, err := policy.ParseComputer(agent.computer)
	if err != nil || c.JournalDays() != 90 || c.AdminMinutes == nil || c.AdminMinutes.Value != 5 {
		t.Fatalf("set: %s %v", agent.computer, err)
	}
	if err := api.SetJournalRetention(30); err == nil {
		t.Fatal("30 days accepted")
	}
	if c, _ := policy.ParseComputer(agent.computer); c.JournalDays() != 90 {
		t.Fatalf("not offered: %s", agent.computer)
	}
}
