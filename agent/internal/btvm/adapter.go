package btvm

import "context"

func (m *Manager) adapterReadyLocked() bool {
	return m.enabled && !m.forbidden && !m.renew && m.adapter && m.cid != 0 &&
		m.status != nil && m.status.Ready && m.generation > 0 && m.status.Setup == m.generation
}

// A setup change delays new attachments without cutting an existing
// stream. Turning Bluetooth off cuts even a stream to a VM that won't stop.
func (m *Manager) syncAdapterLocked() {
	if !m.enabled || m.forbidden || m.renew || !m.adapter || m.cid == 0 {
		if m.adapterStop != nil {
			m.adapterStop()
			m.adapterLive, m.adapterStop = nil, nil
		}
		return
	}
	if m.adapterReady != nil && m.adapterReadyLocked() {
		close(m.adapterReady)
		m.adapterReady = nil
	}
}

// WaitAdapter waits without polling while Bluetooth is off or starting.
// The USB side cancels ctx when the adapter leaves or changes hands.
func (m *Manager) WaitAdapter(ctx context.Context) context.Context {
	for ctx.Err() == nil {
		m.mu.Lock()
		if m.adapterReadyLocked() {
			if m.adapterLive == nil {
				m.adapterLive, m.adapterStop = context.WithCancel(context.Background())
			}
			live := m.adapterLive
			m.mu.Unlock()
			return live
		}
		if m.adapterReady == nil {
			m.adapterReady = make(chan struct{})
		}
		ready := m.adapterReady
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx
		case <-ready:
		}
	}
	return ctx
}
