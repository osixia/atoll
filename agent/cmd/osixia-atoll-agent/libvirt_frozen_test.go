package main

import (
	"context"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Libvirt frozen is told in every response, and refuses nothing.
func TestLibvirtFrozen(t *testing.T) {
	frozen, calls := false, 0
	call := withLibvirtFrozen(func(context.Context, *agentv1.Request) *agentv1.Response {
		calls++
		return &agentv1.Response{}
	}, func() bool { return frozen })
	snapshot := &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT}
	if r := call(t.Context(), snapshot); len(r.Diagnostics) != 0 {
		t.Fatal(r.Diagnostics)
	}
	frozen = true
	r := call(t.Context(), snapshot)
	if calls != 2 || r.Error != "" || len(r.Diagnostics) != 1 || r.Diagnostics[0].Id != "libvirt" || r.Diagnostics[0].State != agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED {
		t.Fatal(r)
	}
	if r := call(t.Context(), &agentv1.Request{Action: agentv1.Action_ACTION_DIAGNOSTICS}); len(r.Diagnostics) != 0 {
		t.Fatal(r.Diagnostics)
	}
}
