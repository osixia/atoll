package agentclient

import (
	"context"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type renewalAgent struct{ request *agentv1.Request }

func (a *renewalAgent) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	a.request = r
	return &agentv1.Response{
		IsletUpdatePlan: &agentv1.IsletUpdatePlan{Decision: agentv1.IsletUpdatePlan_DECISION_DOWNLOAD},
		IsletUpdateCandidates: []*agentv1.IsletUpdateCandidate{{
			Environment: "islet-00000001", Used: true, RenewImposed: true, RenewBackupImposed: true,
		}},
	}, nil
}

func TestRenewalIntent(t *testing.T) {
	agent := &renewalAgent{}
	c := &Client{IPC: agent}
	candidates, _, err := c.IsletUpdates(t.Context(), nil)
	if err != nil || len(candidates) != 1 || !candidates[0].RenewImposed || !candidates[0].RenewBackupImposed || candidates[0].RenewBackup {
		t.Fatalf("renewal rules lost: %+v, %v", candidates, err)
	}
	for _, intent := range []Renewal{{Automatic: true}, {Keep: true}} {
		if err := c.RenewIslet(t.Context(), "islet-00000001", nil, nil, "", SignedCatalog{}, intent); err != nil {
			t.Fatal(err)
		}
		if r := agent.request; !r.IsletRenew || r.IsletRenewAutomatic != intent.Automatic || r.IsletRenewKeep != intent.Keep {
			t.Fatalf("renewal intent lost: %v", r)
		}
	}
}

// The time of the next search comes from osixia-atoll-agent, in milliseconds
// for the interface; none without.
func TestPlanNextSearch(t *testing.T) {
	r := &agentv1.Response{IsletUpdatePlan: &agentv1.IsletUpdatePlan{Decision: agentv1.IsletUpdatePlan_DECISION_NONE, NextSearchUnix: 1790000000}}
	if p, err := plan(r); err != nil || p.NextSearch != 1790000000000 {
		t.Fatalf("%+v %v", p, err)
	}
	r.IsletUpdatePlan.NextSearchUnix = 0
	if p, err := plan(r); err != nil || p.NextSearch != 0 {
		t.Fatalf("%+v %v", p, err)
	}
}
