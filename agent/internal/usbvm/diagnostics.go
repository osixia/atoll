package usbvm

import agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"

// DiagnosticState is the state of the VM for the assistance and the bars
// (ARCHITECTURE.md 10.7): ready once its agent answers, unavailable while it
// is down, starting otherwise, a start or a restart under way not being a
// failure.
func (m *Manager) DiagnosticState() agentv1.DiagnosticState {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.connected:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY
	case m.down:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE
	default:
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING
	}
}

// setDown tells whether the VM stopped, or did not start, while wanted;
// the change is told as the others (Changed).
func (m *Manager) setDown(down bool) {
	m.mu.Lock()
	changed := m.down != down
	m.down = down
	m.mu.Unlock()
	if changed && m.Changed != nil {
		m.Changed()
	}
}
