package btvm

import (
	"time"

	btvmv1 "github.com/osixia/atoll/agent/internal/btvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
)

// Revoke cancels pending operations even if the VM no longer reports
// ready. The lock does not wait behind a pairing or its confirmation.
// No answer is needed: command zero is reserved for this notification.
func (m *Manager) Revoke() error {
	m.mu.Lock()
	m.revokedThrough = m.nextID
	conn := m.conn
	m.mu.Unlock()
	if conn == nil {
		return nil
	}
	m.write.Lock()
	defer m.write.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	c := &btvmv1.Command{Action: &btvmv1.Command_Revoke{Revoke: true}}
	err := frame.Write(conn, &btvmv1.HostMessage{Body: &btvmv1.HostMessage_Command{Command: c}}, MaxFrame)
	if err != nil {
		// A broken port must also end the VM's pending approvals.
		conn.Close()
	}
	return err
}

func (m *Manager) revoked(id uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return id <= m.revokedThrough || m.locked()
}

func (m *Manager) locked() bool {
	return m.Locked != nil && m.Locked()
}

func startsBluetooth(c *btvmv1.Command) bool {
	switch a := c.Action.(type) {
	case *btvmv1.Command_Pair, *btvmv1.Command_Connect, *btvmv1.Command_Confirm:
		return true
	case *btvmv1.Command_Discover:
		return a.Discover
	}
	return false
}
