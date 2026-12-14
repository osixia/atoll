package vpnvm

import agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"

func (m *Manager) DiagnosticState() agentv1.DiagnosticState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.port != nil {
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY
	}
	// Stopped since no tunnel needs it: not a fault.
	if m.idle {
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED
	}
	return agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE
}
