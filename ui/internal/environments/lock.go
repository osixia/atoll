package environments

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
)

// Lock closes the screens of the environments shown and pauses those
// running, for the lock of the computer (ARCHITECTURE.md 11.1.3), which
// osixia-atoll-agent decides; Unlock resumes those it paused and shows again those
// it closed. Locked twice, the first counts.
func (m *Manager) Lock(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	m.use.Lock()
	m.mu.Lock()
	if m.lockShown != nil {
		m.mu.Unlock()
		m.use.Unlock()
		return m.checkPaused(ctx)
	}
	shown := append([]string{}, m.shown...)
	m.shown, m.lockShown = nil, shown
	m.mu.Unlock()
	for _, id := range shown {
		m.Engine.Hide(id)
	}
	m.use.Unlock()
	m.refresh(ctx, false)
	paused := []string{}
	var pauseErr error
	for _, s := range m.Statuses() {
		if s.State != StateRunning {
			continue
		}
		if err := m.Engine.Pause(ctx, s.ID); err != nil {
			pauseErr = errors.Join(pauseErr, fmt.Errorf("%s: %w", s.ID, err))
			continue
		}
		paused = append(paused, s.ID)
	}
	m.mu.Lock()
	m.lockPaused = paused
	m.mu.Unlock()
	log.Printf("environments: locked, %d paused, %d hidden", len(paused), len(shown))
	return errors.Join(pauseErr, m.checkPaused(ctx))
}

func (m *Manager) checkPaused(ctx context.Context) error {
	m.refresh(ctx, true)
	var err error
	for _, s := range m.Statuses() {
		if s.State == StateRunning || s.State == StateUnknown {
			err = errors.Join(err, fmt.Errorf("%s: pause not confirmed (%s)", s.ID, s.State))
		}
	}
	return err
}

// Locked tells whether the environments are locked (Lock).
func (m *Manager) Locked() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lockShown != nil
}

// Unlock resumes what Lock paused, then shows again what it closed.
func (m *Manager) Unlock(ctx context.Context) {
	m.mu.Lock()
	shown, paused := m.lockShown, m.lockPaused
	m.lockShown, m.lockPaused = nil, nil
	m.mu.Unlock()
	if shown == nil {
		return
	}
	held := func(id string) bool { return m.Held != nil && m.Held(id) }
	for _, id := range paused {
		if held(id) {
			continue
		}
		if err := m.Engine.Start(ctx, id); err != nil {
			log.Printf("environments: %s not resumed after the lock: %v", id, err)
			continue
		}
		if m.OnResumed != nil {
			m.OnResumed(id)
		}
	}
	// osixia-atoll-agent resumes, at the unlock, the islets it paused at the lock,
	// often before the interface sees them running: read them again.
	m.refresh(ctx, true)
	for _, id := range shown {
		if held(id) {
			continue
		}
		if !slices.Contains(paused, id) {
			s, ok := m.status(id)
			if ok && s == StatePaused {
				// Shown at the lock and paused by it: back on screen.
				if err := m.Engine.Start(ctx, id); err != nil {
					log.Printf("environments: %s not resumed after the lock: %v", id, err)
					continue
				}
				if m.OnResumed != nil {
					m.OnResumed(id)
				}
			} else if !ok || s != StateRunning {
				continue
			}
		}
		if err := m.Show(ctx, id); err != nil {
			log.Printf("environments: %s not shown again after the lock: %v", id, err)
		}
	}
	log.Printf("environments: unlocked")
	m.refresh(ctx, true)
}

func (m *Manager) status(id string) (State, bool) {
	for _, s := range m.Statuses() {
		if s.ID == id {
			return s.State, true
		}
	}
	return "", false
}

// Withdraw closes on their screens the islets osixia-atoll-agent paused, and
// tells whether one was shown: left there, a frozen picture would pass for
// an islet that works.
func (m *Manager) Withdraw(ctx context.Context, ids []string) bool {
	m.use.Lock()
	defer m.use.Unlock()
	m.mu.Lock()
	var gone []string
	m.shown = slices.DeleteFunc(m.shown, func(id string) bool {
		if slices.Contains(ids, id) {
			gone = append(gone, id)
			return true
		}
		return false
	})
	m.mu.Unlock()
	for _, id := range gone {
		m.Engine.Hide(id)
	}
	m.refresh(ctx, true)
	return len(gone) != 0
}
