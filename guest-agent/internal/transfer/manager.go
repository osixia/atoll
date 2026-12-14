package transfer

import (
	"context"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"

	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

// ErrBusy: an offer is already open, and waits for the bar of the host.
var ErrBusy = errors.New("a send is already open")

// ErrUnavailable: the host is not connected, or does not take sends now.
var ErrUnavailable = errors.New("the host does not take sends now")

// ErrNoService: the send command found no guest agent to give the paths to.
var ErrNoService = errors.New("the Osixia Atoll service does not answer")

// offerLifetime forgets an offer the host never closed, such as one lost in
// a restart of the host: a timer, not a polling.
const offerLifetime = time.Hour

// Manager keeps the open offer of this guest and serves the files port when
// the host opens it.
type Manager struct {
	// Open opens the files port.
	Open func(ctx context.Context) (Port, error)
	// Offer sends an offer on the guest agent channel; it fails when the host is
	// not connected or does not speak protocol version 5.
	Offer     func(*guestagentv1.SendOffer) error
	Receiver  *Receiver
	OnUpdated func()
	OnIdle    func()

	mu      sync.Mutex
	walking bool
	plan    *Plan
	offerID uint32
	expire  *time.Timer
	busy    atomic.Bool
	sharing atomic.Bool
}

// SetSharing controls local menu visibility, without granting send rights.
func (m *Manager) SetSharing(available bool) { m.sharing.Store(available) }

// Request plans and offers the send of local paths chosen by the person. A
// new request while an offer is open is refused.
func (m *Manager) Request(paths []string) error { return m.RequestAs(paths, nil) }

// RequestAs is Request for the person id: the plan keeps id, released with
// it, to open the files when the host starts the send.
func (m *Manager) RequestAs(paths []string, id Identity) error {
	m.mu.Lock()
	if m.walking || m.plan != nil || m.busy.Load() {
		m.mu.Unlock()
		release(id)
		return ErrBusy
	}
	m.walking = true
	m.mu.Unlock()

	var plan *Plan
	err := as(id, func() (err error) {
		plan, err = Walk(paths)
		return err
	})

	m.mu.Lock()
	defer m.mu.Unlock()
	m.walking = false
	if err != nil {
		release(id)
		return err
	}
	plan.id = id
	if m.offerID++; m.offerID == 0 {
		m.offerID = 1
	}
	if err := m.Offer(plan.Offer(m.offerID)); err != nil {
		release(id)
		return err
	}
	m.plan = plan
	offer := m.offerID
	m.expire = time.AfterFunc(offerLifetime, func() { m.Closed(offer) })
	return nil
}

// pending returns the plan of the open offer id.
func (m *Manager) pending(id uint32) *Plan {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.plan == nil || id != m.offerID {
		return nil
	}
	return m.plan
}

// Closed forgets the offer id, which the host closed.
func (m *Manager) Closed(id uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.plan != nil && id == m.offerID {
		m.forget()
	}
}

// Disconnected forgets the open offer: a host that comes back does not know
// it any more.
func (m *Manager) Disconnected() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forget()
}

func (m *Manager) forget() {
	if m.plan != nil {
		release(m.plan.id)
	}
	m.plan = nil
	if m.expire != nil {
		m.expire.Stop()
		m.expire = nil
	}
	if m.OnIdle != nil {
		m.OnIdle()
	}
}

// FilesOpen serves the files port the host just opened, once at a time.
func (m *Manager) FilesOpen(ctx context.Context) {
	if !m.busy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer func() {
			m.busy.Store(false)
			if m.OnIdle != nil {
				m.OnIdle()
			}
		}()
		port, err := m.Open(ctx)
		if err != nil {
			log.Printf("files port: %v", err)
			return
		}
		stop := context.AfterFunc(ctx, func() { port.Close() })
		defer stop()
		defer port.Close()
		if err := serveWithUpdate(port, m.pending, m.Receiver, m.forwardUpdate); err != nil {
			log.Printf("files port: %v", err)
		}
	}()
}
