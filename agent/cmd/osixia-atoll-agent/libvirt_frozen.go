package main

import (
	"context"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// withLibvirtFrozen adds to every response that libvirt no longer answers:
// a grave anomaly of the bars, before that of each VM it keeps from
// starting (ARCHITECTURE.md 10.7, « Ordinateur bloqué »). Nothing is
// refused nor given back to the computer for it. Not in
// ACTION_DIAGNOSTICS, whose components are fixed.
func withLibvirtFrozen(call func(context.Context, *agentv1.Request) *agentv1.Response, frozen func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		if response != nil && r.Action != agentv1.Action_ACTION_DIAGNOSTICS && frozen() {
			response.Diagnostics = append(response.Diagnostics, &agentv1.DiagnosticComponent{Id: "libvirt", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED})
		}
		return response
	}
}
