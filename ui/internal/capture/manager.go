package capture

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"os"
	"slices"
	"sync"
)

//go:embed 90-osixia-atoll-capture.conf
var ClientRules []byte

const RulesPath = "/usr/share/pipewire/client.conf.d/90-osixia-atoll-capture.conf"
const Prefix = "osixia-atoll-microphone-"
const StreamPrefix = "osixia-atoll-vm-microphone-"

type Manager struct {
	// Available is the health of the shared audio graph, set before Run.
	// It is checked independently of routing commands, which may be slow.
	Available func() bool
	mu        sync.Mutex
	sources   map[string]*Source
	targets   map[string]string
	stopped   bool
	voice     bool
	lastError string
	// Decide goes through the authenticated host agent and updates UI state.
	Decide func(context.Context, string, bool) error

	// The last decision of the agent, given by Decided (dmu, apart from mu:
	// Decided is called from the client of the agent, even while mu is
	// held). The agent applies it itself: it starts the relay of the
	// microphone of an islet only while it allows it, and stops it to take
	// it back (ARCHITECTURE.md 10.1); these gates only follow it.
	dmu      sync.Mutex
	choice   bool
	allowed  []string
	wake     chan struct{}
	wakeOnce sync.Once
}

// Decided receives a decision of the agent, which every response of the
// agent carries; none (the agent gone) closes the gates. It never blocks.
func (m *Manager) Decided(choice bool, allowed []string) {
	m.dmu.Lock()
	m.choice, m.allowed = choice, allowed
	m.dmu.Unlock()
	m.Wake()
}

// Wake makes Run apply the decision again, coalesced.
func (m *Manager) Wake() {
	select {
	case m.changes() <- struct{}{}:
	default:
	}
}

func (m *Manager) changes() chan struct{} {
	m.wakeOnce.Do(func() { m.wake = make(chan struct{}, 1) })
	return m.wake
}

// Prepare starts a closed source, before a VM can open any capture stream.
func (m *Manager) Prepare(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return errors.New("Le microphone protégé est arrêté.")
	}
	rules, err := os.ReadFile(RulesPath)
	if err != nil || !bytes.Equal(rules, ClientRules) {
		return errors.New("La protection du microphone doit être installée : réinstallez le service Osixia Atoll.")
	}
	if m.sources == nil {
		m.sources = map[string]*Source{}
	}
	if m.sources[id] != nil {
		return nil
	}
	if len(m.sources) >= 16 {
		return errors.New("Trop de microphones protégés sont ouverts.")
	}
	source, err := Open(Prefix + id)
	if err != nil {
		return err
	}
	m.sources[id] = source
	defer m.Wake()
	return nil
}

func (m *Manager) Targets(targets map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sources {
		if m.targets[id] != targets[id] {
			_ = s.Refresh(false, "")
		}
	}
	m.targets = targets
	// A gate closed for a new target opens again at once on it.
	defer m.Wake()
}

func (m *Manager) SetAllowed(ctx context.Context, id string, allow bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !allow {
		if s := m.sources[id]; s != nil {
			_ = s.Refresh(false, "")
		}
	}
	if m.Decide == nil {
		return errors.New("Le service du microphone n’est pas disponible.")
	}
	return m.Decide(ctx, id, allow)
}

// opens tells whether a gate opens: the agent decides the choice, names
// the islet, and a microphone is there.
func opens(choice bool, allowed []string, id, target string) bool {
	return choice && slices.Contains(allowed, id) && target != ""
}

// Run applies each decision of the agent as it comes (Decided), and each
// change of the targets, until ctx ends; nothing in between. A dead agent
// closes the gates at once (Decided without decision), a vanished
// interface with its sources.
func (m *Manager) Run(ctx context.Context) {
	defer m.Close()
	wake := m.changes()
	for {
		m.refresh()
		select {
		case <-ctx.Done():
			return
		case <-wake:
		}
	}
}

func (m *Manager) refresh() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped || len(m.sources) == 0 {
		return
	}
	m.dmu.Lock()
	choice, allowed := m.choice, m.allowed
	m.dmu.Unlock()
	// Without a usable graph every gate stays closed.
	ready := m.Available == nil || m.Available()
	for id, source := range m.sources {
		allow := ready && opens(choice, allowed, id, m.targets[id])
		if err := source.Refresh(allow, m.targets[id], m.voice); err != nil {
			m.lastError = err.Error()
			m.voice = false
			source.Close()
			delete(m.sources, id)
		}
	}
}

func (m *Manager) Voice() bool   { m.mu.Lock(); defer m.mu.Unlock(); return m.voice }
func (m *Manager) Error() string { m.mu.Lock(); defer m.mu.Unlock(); return m.lastError }

func (m *Manager) SetVoice(on bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Unload the treatment synchronously when disabled, before returning.
	for _, source := range m.sources {
		if err := source.Refresh(false, ""); err != nil && on {
			m.voice = false
			return err
		}
	}
	m.voice = on
	m.lastError = ""
	defer m.Wake()
	return nil
}

func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = true
	for id, s := range m.sources {
		s.Close()
		delete(m.sources, id)
	}
}
