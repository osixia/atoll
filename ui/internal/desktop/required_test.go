package desktop

import (
	"context"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
)

type requiredProbe struct{ started chan struct{} }

func (p *requiredProbe) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	if r.Action == agentv1.Action_ACTION_REQUIRED_ISLETS_STARTED {
		p.started <- struct{}{}
	}
	return &agentv1.Response{}, nil
}

// A new agent learns that a required islet still waits, so that it retries
// at the next network change; nothing is told when none waits.
func TestRequiredRedeclaredToNewAgent(t *testing.T) {
	probe := &requiredProbe{started: make(chan struct{}, 4)}
	a := &App{Agent: &agentclient.Client{IPC: probe}}
	a.required.list = []RequiredIslet{{Key: "absent", State: requiredMissing}}
	a.redeclareRequired()
	a.required.list = append(a.required.list, RequiredIslet{Key: "bureau", State: requiredWaiting})
	a.redeclareRequired()
	select {
	case <-probe.started:
	case <-time.After(time.Second):
		t.Fatal("the waiting islet was not told to the new agent")
	}
	select {
	case <-probe.started:
		t.Fatal("told without an islet waiting")
	case <-time.After(100 * time.Millisecond):
	}
}
