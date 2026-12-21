package desktop

import (
	"errors"
	"testing"

	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// The organisation named here goes to osixia-atoll-agent, then shows in the main
// window and in the bars.
func TestOrganizationUpdatesWindowsAndBars(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent = preferences.Load(""), &agentclient.Client{IPC: agent}
	if err := NewAPI(a).SetOrganization(" Mon atelier ", ""); err != nil {
		t.Fatal(err)
	}
	state := a.snapshot()
	if !state.OrganizationEditable || state.Organization == nil || state.Organization.Name != "Mon atelier" {
		t.Fatalf("identity missing from main window: %+v, %s", state.Organization, agent.organization)
	}
	if got := a.barState().Organization; got != "Mon atelier" {
		t.Fatalf("bar identity %q", got)
	}
	if err := NewAPI(a).SetOrganization("", ""); err != nil || a.organization() != nil {
		t.Fatalf("not removed: %v %+v", err, a.organization())
	}
}

// The name stays while the organisation gives assistance or catalogs.
func TestOrganizationKeepsItsName(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`), organization: []byte(`{"name":"MDM","support":{"phone":"01 02 03 04 05"}}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent = preferences.Load(""), &agentclient.Client{IPC: agent}
	if err := NewAPI(a).SetOrganization("", ""); !errors.Is(err, errOrganizationKept) {
		t.Fatalf("name removed with its assistance: %v", err)
	}
	if err := NewAPI(a).SetOrganization("Atelier", ""); err != nil || a.organization().Support == nil {
		t.Fatalf("assistance lost: %v %+v", err, a.organization())
	}
}

func TestOrganizationKeepsPublicCatalogs(t *testing.T) {
	agent := &policyAgent{policy: []byte(`{}`), organization: []byte(`{"name":"Atelier","publicCatalogs":[{"url":"https://catalog.example.org/v1/catalog.json","publisher":"atelier","key":"abababababababababababababababababababababababababababababababab"}]}`)}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent = preferences.Load(""), &agentclient.Client{IPC: agent}
	if err := NewAPI(a).SetOrganization("", ""); !errors.Is(err, errOrganizationKept) {
		t.Fatalf("removed name while giving a public catalog: %v", err)
	}
	if err := NewAPI(a).SetOrganization("Exemple", ""); err != nil {
		t.Fatal(err)
	}
	if kept := a.organizationNow().PublicCatalogs; len(kept) != 1 || kept[0].Publisher != "atelier" {
		t.Fatal("public catalog lost on rename")
	}
}
