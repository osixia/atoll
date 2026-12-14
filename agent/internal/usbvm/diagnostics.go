package usbvm

import agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"

func (m *Manager) DiagnosticState() agentv1.DiagnosticState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fallback {
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_FALLBACK
	}
	if m.connected {
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY
	}
	return agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE
}
