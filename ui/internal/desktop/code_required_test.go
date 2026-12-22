package desktop

import (
	"context"
	"sync/atomic"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
	"github.com/osixia/atoll/ui/internal/settings"
)

// codeRequiredAgent keeps the documents as policyAgent and, as
// osixia-atoll-agent, closes the administrator mode of a computer without a
// code while the organisation requires one.
type codeRequiredAgent struct {
	policyAgent
	required atomic.Bool
}

func (r *codeRequiredAgent) Call(ctx context.Context, req *agentv1.Request) (*agentv1.Response, error) {
	response, err := r.policyAgent.Call(ctx, req)
	required := r.required.Load()
	response.Admin = &agentv1.AdminState{Open: !required, CodeRequired: required}
	return response, err
}

// A code required, none chosen: the administrator mode without code no
// longer shows. What requires it is still to be decided (ARCHITECTURE.md 1).
func TestCodeRequiredClosesTheModeWithoutCode(t *testing.T) {
	agent := &codeRequiredAgent{policyAgent: policyAgent{policy: []byte(`{}`), organization: []byte(`{}`)}}
	a := New("", "", "", false, &environments.Simulated{}, settings.PortalCheck{})
	a.Preferences, a.Agent = preferences.Load(""), &agentclient.Client{IPC: agent}
	api := NewAPI(a)
	if err := api.ShowAdmin(true); err != nil || !a.snapshot().AdminShown {
		t.Fatalf("mode without code: %v %+v", err, a.snapshot().Admin)
	}
	agent.required.Store(true)
	if err := a.Agent.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if state := a.snapshot(); state.AdminShown || !state.Admin.CodeRequired {
		t.Fatalf("code required: shown %v, %+v", state.AdminShown, state.Admin)
	}
}
