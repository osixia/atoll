package netvm

import agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"

// DiagnosticState is the state of the VM for the assistance: in service
// once it applied the latest configuration.
func (m *Manager) DiagnosticState() agentv1.DiagnosticState {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.port == nil:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE
	case m.status == nil || m.config == nil || m.status.Generation != m.config.Generation:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING
	default:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY
	}
}
