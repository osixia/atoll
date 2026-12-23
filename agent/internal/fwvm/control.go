package fwvm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"google.golang.org/protobuf/proto"
)

const (
	// PlanTime includes serialisation, transmission and confirmation.
	PlanTime = sysvm.ApplyTime
	// CutTime bounds host isolation independently of the caller's deadline.
	CutTime = 2 * time.Second
)

var paths = []string{ClearTap, EncryptedTap, Uplink}

var ErrIsolation = errors.New("host firewall paths could not be isolated")

func (m *Manager) setLink(ctx context.Context, name string, up bool) error {
	if m.SetLink != nil {
		return m.SetLink(ctx, name, up)
	}
	if !up {
		// Before the first boot there may be no path to close. Only ENOENT
		// counts as absence; other inspection failures are not safe closure.
		if _, err := os.Stat(filepath.Join("/sys/class/net", name)); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
	}
	state := "down"
	if up {
		state = "up"
	}
	return m.command(ctx, "/usr/sbin/ip", "link", "set", "dev", name, state)
}

// closePaths cuts both clear and encrypted traffic and direct access on
// the host. tc redirects cannot deliver into these administratively down taps.
// The control lock prevents a restart or another plan reopening them midway.
func (m *Manager) closePaths(ctx context.Context) error {
	if m.blocked {
		return nil
	}
	var failures []error
	for _, path := range paths {
		if err := m.setLink(ctx, path, false); err != nil {
			failures = append(failures, fmt.Errorf("close %s: %w", path, err))
		}
	}
	m.blocked = len(failures) == 0
	return errors.Join(failures...)
}

func (m *Manager) openPaths(ctx context.Context) error {
	// A partially successful opening is no longer known to be closed.
	m.blocked = false
	for _, path := range paths {
		if err := m.setLink(ctx, path, true); err != nil {
			return err
		}
	}
	return nil
}

// quarantine runs under control, with its own deadlines. If the host cannot
// close every path, destroying the VM is the fallback. A double failure is
// returned explicitly: it must never be reported as successful isolation.
func (m *Manager) quarantine() error {
	ctx, cancel := context.WithTimeout(context.Background(), CutTime)
	err := m.closePaths(ctx)
	cancel()
	if err == nil {
		return nil
	}
	stop, cancel := context.WithTimeout(context.Background(), CutTime)
	defer cancel()
	virsh := m.Virsh
	if virsh == nil {
		virsh = sysvm.Virsh
	}
	if _, stopped := virsh(stop, nil, "destroy", m.Config.Name); stopped != nil {
		return errors.Join(ErrIsolation, err, fmt.Errorf("could not stop firewall VM: %w", stopped))
	}
	// Paths that failed to close remain unknown. A fresh boot must close
	// them again; an acknowledgement from the destroyed VM cannot reopen them.
	return nil
}

func (m *Manager) isolate() error {
	ctx, cancel := context.WithTimeout(context.Background(), PlanTime)
	defer cancel()
	unlock, err := m.control.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return m.quarantine()
}

func (m *Manager) notifyLocked() {
	if m.changed != nil {
		close(m.changed)
	}
	m.changed = make(chan struct{})
}

// failLocked forgets the connection and the pending opening. The next boot
// receives a closed plan, never an opening whose confirmation was lost.
func (m *Manager) failLocked() error {
	m.mu.Lock()
	port := m.port
	m.port, m.applied, m.failed = nil, 0, true
	generation := uint64(1)
	if m.plan != nil {
		generation = m.plan.Generation + 1
	}
	m.plan = &fwvmv1.Plan{Generation: generation, Closed: true}
	m.notifyLocked()
	m.mu.Unlock()
	if port != nil {
		_ = port.Close()
	}
	return m.quarantine()
}

// Block cuts the paths independently of the VM and forgets pending openings.
// It succeeds only if host isolation or destruction of the VM succeeded.
func (m *Manager) Block(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), PlanTime)
	defer cancel()
	unlock, err := m.control.Lock(ctx)
	if err != nil {
		return errors.Join(ErrIsolation, err)
	}
	defer unlock()
	return m.failLocked()
}

// Apply waits for the exact plan on the current connection. Host paths stay
// closed until that confirmation. A closed plan can be queued while the VM
// is absent: the host closure alone already prevents its old plan carrying
// traffic. An opening never succeeds without a running, confirming VM.
func (m *Manager) Apply(ctx context.Context, plan *fwvmv1.Plan) (err error) {
	ctx, cancel := context.WithTimeout(ctx, PlanTime)
	defer cancel()
	unlock, err := m.control.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	defer func() {
		if err != nil {
			err = errors.Join(err, m.failLocked())
		}
	}()
	if err := Validate(plan); err != nil {
		return err
	}
	plan = proto.Clone(plan).(*fwvmv1.Plan)
	m.mu.Lock()
	plan.Generation = 1
	if m.plan != nil {
		plan.Generation = m.plan.Generation
		if !proto.Equal(m.plan, plan) {
			plan.Generation++
		}
	}
	unchanged := m.plan != nil && proto.Equal(m.plan, plan)
	port := m.port
	confirmed := port != nil && m.applied == plan.Generation && !m.failed
	// A plan that only adds to the one the VM confirmed on this connection,
	// its paths open, needs no cut: the former one, applied meanwhile,
	// allows nothing taken away (Widens).
	widening := !unchanged && port != nil && m.plan != nil && m.applied == m.plan.Generation && !m.failed && !m.blocked && Widens(m.plan, plan)
	m.plan = plan
	m.mu.Unlock()
	if unchanged && confirmed && (plan.Closed && m.blocked || !plan.Closed && !m.blocked) {
		return nil
	}
	if !widening {
		if err := m.closePaths(ctx); err != nil {
			return err
		}
	}
	if port == nil {
		if plan.Closed {
			return nil
		}
		return errors.New("firewall VM not connected")
	}
	if !confirmed {
		if err := m.send(ctx, port, plan); err != nil {
			return err
		}
	}
	if err := m.wait(ctx, port, plan.Generation); err != nil {
		return err
	}
	if !plan.Closed && !widening {
		if err := m.openPaths(ctx); err != nil {
			return err
		}
		// A disconnect during the host commands also invalidates this opening.
		return m.wait(ctx, port, plan.Generation)
	}
	return nil
}

func (m *Manager) wait(ctx context.Context, port net.Conn, generation uint64) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		m.mu.Lock()
		if m.port != port || m.plan == nil || m.plan.Generation != generation {
			m.mu.Unlock()
			return errors.New("firewall connection or plan changed")
		}
		if m.applied == generation {
			failed := m.failed
			m.mu.Unlock()
			if failed {
				return errors.New("firewall plan failed")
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

// bind serialises the initial replay with Apply: an older snapshot must
// never be sent after a more recent plan. A new connection resets all acks.
func (m *Manager) bind(ctx context.Context, conn net.Conn) error {
	ctx, cancel := context.WithTimeout(ctx, PlanTime)
	defer cancel()
	unlock, err := m.control.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	m.mu.Lock()
	m.port, m.applied, m.failed, m.down = conn, 0, false, false
	plan := m.plan
	m.notifyLocked()
	m.mu.Unlock()
	if err := m.GiveClock(ctx); err != nil {
		return err
	}
	if plan != nil {
		return m.send(ctx, conn, plan)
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
	return m.write.Write(ctx, port, &fwvmv1.HostMessage{Body: &fwvmv1.HostMessage_Clock{Clock: now}}, MaxFrame)
}

func (m *Manager) record(conn net.Conn, status *fwvmv1.Status) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.port != conn {
		return errors.New("stale firewall connection")
	}
	if m.plan == nil {
		if status.Generation != 0 {
			return errors.New("unexpected firewall generation")
		}
		return nil
	}
	if status.Generation > m.plan.Generation {
		return errors.New("future firewall generation")
	}
	if status.Generation < m.plan.Generation {
		return nil
	}
	if m.applied != status.Generation || m.failed != status.Failed {
		m.applied, m.failed = status.Generation, status.Failed
		m.notifyLocked()
	}
	return nil
}
