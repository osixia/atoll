package desktop

import (
	"context"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// restrictedAgent keeps the organisation as policyAgent and, as
// osixia-atoll-agent, closes the administrator mode of a computer without a
// code once Diffusion Restreinte is declared.
type restrictedAgent struct{ policyAgent }

func (r *restrictedAgent) Call(ctx context.Context, req *agentv1.Request) (*agentv1.Response, error) {
	response, err := r.policyAgent.Call(ctx, req)
	o, _ := policy.ParseOrganization(response.Organization)
	response.Admin = &agentv1.AdminState{Open: !o.RestrictedDistribution, CodeRequired: o.RestrictedDistribution}
	return response, err
}

// Diffusion Restreinte goes to osixia-atoll-agent in the organisation, the
// rest of it kept, and shows in the state, the organisation named or not;
// the administrator mode without code then no longer shows, the
// organisation requiring a code.
func TestRestrictedDistribution(t *testing.T) {
	agent := &restrictedAgent{policyAgent{policy: []byte(`{}`), organization: []byte(`{"name":"Atelier"}`)}}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent = preferences.Load(""), &agentclient.Client{IPC: agent}
	api := NewAPI(a)
	if err := api.SetOrganization("Atelier", ""); err != nil {
		t.Fatal(err)
	}
	if err := api.ShowAdmin(true); err != nil || !a.snapshot().AdminShown || a.snapshot().RestrictedDistribution {
		t.Fatalf("mode without code: %v %+v", err, a.snapshot().Admin)
	}
	if err := api.SetRestrictedDistribution(true); err != nil {
		t.Fatal(err)
	}
	o, err := policy.ParseOrganization(agent.organization)
	if err != nil || !o.RestrictedDistribution || o.Name != "Atelier" {
		t.Fatalf("sent: %v %s", err, agent.organization)
	}
	state := a.snapshot()
	if !state.RestrictedDistribution || state.AdminShown || !state.Admin.CodeRequired {
		t.Fatalf("state: restricted %v, shown %v, %+v", state.RestrictedDistribution, state.AdminShown, state.Admin)
	}
	if err := api.SetOrganization("", ""); err != nil || !a.snapshot().RestrictedDistribution {
		t.Fatalf("not shown without a name: %v", err)
	}
	if err := api.SetRestrictedDistribution(false); err != nil || a.snapshot().RestrictedDistribution {
		t.Fatalf("not lifted: %v", err)
	}
}
