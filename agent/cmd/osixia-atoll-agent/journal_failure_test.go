package main

import (
	"context"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// A journal that fails is told in every response, and refuses nothing.
func TestJournalFailure(t *testing.T) {
	failing, calls := false, 0
	call := withJournalFailure(func(context.Context, *agentv1.Request) *agentv1.Response {
		calls++
		return &agentv1.Response{}
	}, func() bool { return failing })
	snapshot := &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}
	if r := call(t.Context(), snapshot); len(r.Diagnostics) != 0 {
		t.Fatal(r.Diagnostics)
	}
	failing = true
	r := call(t.Context(), snapshot)
	if calls != 2 || r.Error != "" || len(r.Diagnostics) != 1 || r.Diagnostics[0].Id != "journal" || r.Diagnostics[0].State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED {
		t.Fatal(r)
	}
	if r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_DIAGNOSTICS}); len(r.Diagnostics) != 0 {
		t.Fatal(r.Diagnostics)
	}
}
