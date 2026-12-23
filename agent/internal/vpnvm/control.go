package vpnvm

import (
	"context"
	"errors"
	"maps"
	"net"
	"time"

	"github.com/osixia/atoll/agent/internal/sysvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	"google.golang.org/protobuf/proto"
)

func (m *Manager) notifyLocked() {
	if m.changed != nil {
		close(m.changed)
	}
	m.changed = make(chan struct{})
}

func (m *Manager) clearStateLocked() {
	m.handshakes, m.probes, m.keys, m.answers, m.addresses = nil, nil, nil, nil, nil
	m.applied, m.failed = 0, false
}

// Configure confirms the actual routing/key configuration before the host
// opens its firewall. With no VM it only queues the configuration and clears
// every cached handshake: no tunnel is considered up until the fresh VM's
// current-generation status. Partial configurations never authorise traffic.
func (m *Manager) Configure(ctx context.Context, config *vpnvmv1.Config) (err error) {
	ctx, cancel := context.WithTimeout(ctx, sysvm.ApplyTime)
	defer cancel()
	unlock, err := m.control.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := Validate(config); err != nil {
		return err
	}
	config = proto.Clone(config).(*vpnvmv1.Config)
	m.mu.Lock()
	config.Generation = 1
	if m.config != nil {
		config.Generation = m.config.Generation
		if !proto.Equal(m.config, config) {
			config.Generation++
		}
	}
	confirmed := m.config != nil && proto.Equal(m.config, config) && m.port != nil && m.applied == config.Generation && !m.failed
	port := m.port
	// A first tunnel starts the VM; the last one gone, it stays Linger.
	if before, after := tunnels(m.config), tunnels(config); (before == 0) != (after == 0) {
		if after == 0 {
			if until := time.Now().Add(m.linger()); until.After(m.holdUntil) {
				m.holdUntil = until
			}
		}
		m.signalLocked()
	}
	m.config = config
	if !confirmed {
		m.clearStateLocked()
		m.notifyLocked()
	}
	m.mu.Unlock()
	if confirmed || port == nil {
		return nil
	}
	defer func() {
		if err != nil {
			m.mu.Lock()
			if m.port == port {
				m.port = nil
				m.clearStateLocked()
				m.notifyLocked()
			}
			m.mu.Unlock()
			_ = port.Close()
		}
	}()
	if err := m.send(ctx, port, config); err != nil {
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		m.mu.Lock()
		if m.port != port {
			m.mu.Unlock()
			return errors.New("VPN connection changed")
		}
		if m.applied == config.Generation {
			failed := m.failed
			m.mu.Unlock()
			if failed {
				return errors.New("VPN configuration failed")
			}
			return nil
		}
		if m.changed == nil {
			m.changed = make(chan struct{})
		}
		changed := m.changed
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

func (m *Manager) bind(ctx context.Context, conn net.Conn) error {
	ctx, cancel := context.WithTimeout(ctx, sysvm.ApplyTime)
	defer cancel()
	unlock, err := m.control.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	m.mu.Lock()
	m.port, m.down = conn, false
	m.clearStateLocked()
	m.notifyLocked()
	config := m.config
	m.mu.Unlock()
	if err := m.GiveClock(ctx); err != nil {
		return err
	}
	if config != nil {
		return m.send(ctx, conn, config)
	}
	return nil
}

// GiveClock gives the VM the time of the computer; nothing while it is not
// connected: bind does, first.
func (m *Manager) GiveClock(ctx context.Context) error {
	m.mu.Lock()
	port := m.port
	m.mu.Unlock()
	now, ok := sysvm.Clock()
	if port == nil || !ok {
		return nil
	}
	return m.write.Write(ctx, port, &vpnvmv1.HostMessage{Body: &vpnvmv1.HostMessage_Clock{Clock: now}}, MaxFrame)
}

func (m *Manager) record(conn net.Conn, s *vpnvmv1.Status) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.port != conn {
		return errors.New("stale VPN connection")
	}
	if m.config == nil {
		if s.Generation != 0 {
			return errors.New("unexpected VPN generation")
		}
		return nil
	}
	if s.Generation > m.config.Generation {
		return errors.New("future VPN generation")
	}
	if s.Generation < m.config.Generation {
		return nil
	}
	handshakes, probes, answers := m.handshakes, m.probes, len(m.answers)
	if err := m.stateLocked(s); err != nil {
		return err
	}
	changed := m.applied != s.Generation || m.failed != s.Failed
	if m.Changed != nil && (changed || !maps.Equal(handshakes, m.handshakes) || !maps.Equal(probes, m.probes) || answers != len(m.answers)) {
		m.Changed()
	}
	if s.Failed {
		m.clearStateLocked()
	}
	m.applied, m.failed = s.Generation, s.Failed
	if changed {
		m.notifyLocked()
	}
	return nil
}
