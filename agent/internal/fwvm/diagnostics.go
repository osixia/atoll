package fwvm

import agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"

// DiagnosticState is the state of the VM for the assistance and the bars
// (ARCHITECTURE.md 10.7): in service once it applied the latest plan; a
// start or a restart under way is not a failure.
func (m *Manager) DiagnosticState() agentv1.DiagnosticState {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.port == nil && (m.down || m.failed):
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE
	case m.port == nil:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING
	case m.failed:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED
	case m.plan == nil || m.applied != m.plan.Generation:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING
	default:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY
	}
}
