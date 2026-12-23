package main

import (
	"context"

	"github.com/osixia/atoll/agent/internal/journalout"
	"github.com/osixia/atoll/agent/internal/mdmreport"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// withJournalFailure adds to every response that the journal no longer
// keeps what osixia-atoll-agent writes (ARCHITECTURE.md 13.2, « Journal en
// panne »): a grave anomaly of the bars (ARCHITECTURE.md 10.7), nothing
// refused. Not in ACTION_DIAGNOSTICS, whose components are fixed.
func withJournalFailure(call func(context.Context, *agentv1.Request) *agentv1.Response, failing func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		if response != nil && r.Action != agentv1.Action_ACTION_DIAGNOSTICS && failing() {
			response.Diagnostics = append(response.Diagnostics, &agentv1.DiagnosticComponent{Id: "journal", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED})
		}
		return response
	}
}

// journalOutage is o for the MDM.
func journalOutage(o *journalout.Outage) *mdmreport.JournalOutage {
	if o == nil {
		return nil
	}
	return &mdmreport.JournalOutage{Since: o.Since, Until: o.Until, Missing: o.Missing}
}
