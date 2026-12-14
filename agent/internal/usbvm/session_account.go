package usbvm

import "sync/atomic"

// sessionAccount holds the account of the session set after the start
// (SetSessionUID), on our ISO once the person is chosen (ARCHITECTURE.md
// 6.2); by Manager.
type sessionAccount struct {
	uid atomic.Int64
	set atomic.Bool
}

// SetSessionUID gives the account of the session, which its sockets belong
// to from now on, in place of Config.UID.
func (m *Manager) SetSessionUID(uid int) {
	m.session.uid.Store(int64(uid))
	m.session.set.Store(true)
}

// sessionUID is the account of the session: the one set, else Config.UID.
func (m *Manager) sessionUID() int {
	if m.session.set.Load() {
		return int(m.session.uid.Load())
	}
	return m.Config.UID
}
