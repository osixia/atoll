package agentclient

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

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
