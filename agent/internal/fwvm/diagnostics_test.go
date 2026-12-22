package fwvm

import (
	"net"
	"testing"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestDiagnosticsWaitsForLatestAppliedPlan(t *testing.T) {
	m := &Manager{}
	if m.DiagnosticState() != agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING {
		t.Fatal("a VM not yet connected is not starting")
	}
	m.down = true
	if m.DiagnosticState() != agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE {
		t.Fatal("a VM down is not unavailable")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	m.port, m.plan = a, &fwvmv1.Plan{Generation: 2}
	m.applied = 1
	if m.DiagnosticState() != agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING {
		t.Fatal("unapplied plan is ready")
	}
	m.applied = 2
	if m.DiagnosticState() != agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY {
		t.Fatal("applied plan is not ready")
	}
	m.failed = true
	if m.DiagnosticState() != agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED {
		t.Fatal("failed plan is ready")
	}
	m.port = nil
	if m.DiagnosticState() != agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE {
		t.Fatal("lost connection is ready")
	}
}
