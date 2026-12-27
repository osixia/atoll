package desktop

import (
	"context"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/catalogs"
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

// An islet of another image under the instance name of a required one keeps
// it from coming: said, with which, and nothing is tried; one the policy
// withdraws is only waited for, and once gone, its place is free.
func TestRequiredBlockedByIsletUnderItsName(t *testing.T) {
	const rules = `{"islets":{"bureau":{"image":"osixia/ubuntu","installed":{"value":true,"imposed":true}}}}`
	agent := &withdrawingAgent{policyAgent: policyAgent{policy: []byte(rules)}}
	a, _ := withdrawnDesktop(t, agent)
	a.Catalogs = &catalogs.Catalogs{State: t.TempDir()}
	give := func(w ...*agentv1.IsletWithdrawal) {
		agent.mu.Lock()
		agent.withdrawals = w
		agent.mu.Unlock()
		a.readDocumentsAgain(t.Context())
	}
	state := func() RequiredIslet {
		t.Helper()
		a.installRequiredOnce(t.Context())
		list := a.requiredIslets()
		if len(list) != 1 || list[0].Key != "bureau" {
			t.Fatalf("required: %+v", list)
		}
		return list[0]
	}
	if got := state(); got.State != requiredBlocked || got.By != goneIslet {
		t.Fatalf("not said blocked: %+v", got)
	}
	give(&agentv1.IsletWithdrawal{Environment: goneIslet})
	if got := state(); got.State != requiredWaiting || got.By != goneIslet {
		t.Fatalf("not waited for: %+v", got)
	}
	give(&agentv1.IsletWithdrawal{Environment: goneIslet, Removed: true})
	if _, err := a.forgetErased(agentclient.IsletWithdrawal{ID: goneIslet, Removed: true}); err != nil {
		t.Fatal(err)
	}
	if got := state(); got.State == requiredBlocked || got.By != "" {
		t.Fatalf("still blocked: %+v", got)
	}
}
