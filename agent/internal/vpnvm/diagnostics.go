package vpnvm

import agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"

// DiagnosticState is the state of the VM for the assistance and the bars
// (ARCHITECTURE.md 10.7): a start or a restart under way is not a failure.
func (m *Manager) DiagnosticState() agentv1.DiagnosticState {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.port != nil:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY
	case m.idle:
		// Stopped since no tunnel needs it: not a fault.
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED
	case m.down:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE
	default:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING
	}
}
