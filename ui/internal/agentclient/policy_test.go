package agentclient

import (
	"context"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestCancelPolicyTransferDoesNotWaitForTheTransferConnection(t *testing.T) {
	c := &Client{IPC: &policyAgent{}}
	c.callMu.Lock()
	defer c.callMu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.CancelPolicyTransfer(ctx, "transfer") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("cancellation was queued behind the transfer")
	}
}

// policyAgent answers with a revision, and with its policy when asked.
type policyAgent struct {
	revision, document, computer string
	reads                        int
}

func (p *policyAgent) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	response := &agentv1.Response{PolicyRevision: p.revision}
	if r.Action == agentv1.Action_ACTION_POLICY {
		p.reads++
		response.Policy, response.Computer, response.Organization = []byte(p.document), []byte(p.computer), []byte(`{"name":"Atelier"}`)
	}
	return response, nil
}

// The policy is read when its revision changes, not at each reading of the
// state, with the configuration of the computer; a policy that does not
// read strictly is not taken.
func TestFollowPolicy(t *testing.T) {
	agent := &policyAgent{revision: "1", document: `{"keyboardLayout":{"value":"fr"}}`, computer: `{"publicName":{"value":"PC-1"}}`}
	c := &Client{IPC: agent}
	ctx := context.Background()
	if _, known := c.Policy(); known {
		t.Fatal("policy known before any answer")
	}
	// What Run does at each reading of the state.
	run := func() {
		_ = c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
		c.followPolicy(ctx)
	}
	run()
	if p, known := c.Policy(); !known || p.KeyboardLayout == nil || p.KeyboardLayout.Value != "fr" || c.documents.Computer.PublicName.Value != "PC-1" || c.documents.Organization.Name != "Atelier" || agent.reads != 1 {
		t.Fatalf("policy %+v %v, %d reads", p, known, agent.reads)
	}
	run()
	if agent.reads != 1 {
		t.Fatal("policy read again without a change")
	}
	agent.revision, agent.document = "2", `{"unknown":true}`
	run()
	if p, _ := c.Policy(); p.KeyboardLayout == nil || p.KeyboardLayout.Value != "fr" {
		t.Fatalf("invalid policy taken: %+v", p)
	}
}
