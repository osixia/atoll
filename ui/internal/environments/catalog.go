package environments

import (
	"context"
	"errors"
	"sync"

	"github.com/osixia/atoll/ui/internal/islets"
)

// catalog is what the prototype list adds to the islets imported.
var catalog struct {
	sync.RWMutex
	imported []Environment
}

// List returns the environments, those of the prototype list first. An
// environment may leave at any time: take a new list rather than keeping one.
func List() []Environment {
	catalog.RLock()
	defer catalog.RUnlock()
	list := make([]Environment, 0, len(builtin)+len(catalog.imported))
	list = append(list, builtin...)
	return append(list, catalog.imported...)
}

// SetImported replaces the islets imported.
func SetImported(records []islets.Record) {
	imported := make([]Environment, len(records))
	for i, r := range records {
		imported[i] = FromRecord(r)
	}
	catalog.Lock()
	defer catalog.Unlock()
	catalog.imported = imported
}

// FromRecord makes the environment of an imported islet. Its colour and its
// icon are never its image's (ARCHITECTURE.md 8.5): the violet of Osixia and
// the icon of its system, until the policy or the person chooses others.
func FromRecord(r islets.Record) Environment {
	e := Environment{ID: r.ID, Name: r.Name, Color: DefaultColor, Icon: SystemIcon(r.System), Imported: true, Verified: r.Verified,
		Backupable: r.Backups && !r.Ephemeral, Screens: r.Screens}
	if r.Verified {
		e.Publisher = r.Publisher
	}
	if r.Image != "" {
		e.ImageName = r.ImageName
		if e.ImageName == "" {
			e.ImageName = r.Name
		}
	}
	return e
}

// Forget drops the colour and the icon chosen for an environment that left.
func Forget(id string) {
	appearance.Lock()
	defer appearance.Unlock()
	delete(appearance.colors, id)
	delete(appearance.icons, id)
}

// Refresh reads the states again after the catalog changed.
func (m *Manager) Refresh(ctx context.Context) { m.refresh(ctx, false) }

// ErrIsletReopened tells a background update to wait for the next close.
var ErrIsletReopened = errors.New("islet reopened during the download")

// BeginStoppedUpdate checks the actual state once opening is excluded.
// Unlike a confirmed renewal, a background update must never stop an islet.
func (m *Manager) BeginStoppedUpdate(ctx context.Context, id string) (func(), error) {
	end, err := m.Begin(id, OperationUpdating, nil)
	if err != nil {
		return nil, err
	}
	state, err := m.Engine.State(ctx, id)
	if err != nil {
		end()
		return nil, err
	}
	if state != StateOff {
		end()
		return nil, ErrIsletReopened
	}
	return end, nil
}

// StopThenChange is used only after confirmation of a destructive action.
// Keep one operation lock through the clean shutdown and disk mutation. An
// acknowledgement alone is never enough, and no force-stop fallback is used.
func (m *Manager) StopThenChange(ctx context.Context, id string, kind Operation, change func() error) error {
	return m.closeThenChange(ctx, id, kind, false, change)
}

// KillThenChange is StopThenChange for a change that erases the islet: an
// open or paused islet is cut at once rather than closed cleanly, its work
// being lost anyway; the change still waits until it is off.
func (m *Manager) KillThenChange(ctx context.Context, id string, kind Operation, change func() error) error {
	return m.closeThenChange(ctx, id, kind, true, change)
}

func (m *Manager) closeThenChange(ctx context.Context, id string, kind Operation, kill bool, change func() error) error {
	end, err := m.Begin(id, kind, nil)
	if err != nil {
		return err
	}
	defer end()
	state, err := m.Engine.State(ctx, id)
	if err != nil {
		return err
	}
	if state != StateOff && state != StateAbsent {
		if state != StateRunning && state != StatePaused && state != StateSaved {
			return errors.New("L’état de cet îlot ne peut pas être vérifié. Réessayez.")
		}
		// A saved islet (standby) is not running: its close goes as before.
		if kill && state != StateSaved {
			if err := m.Kill(ctx, id); err != nil {
				return err
			}
		} else if err := m.Control(ctx, id, ReleaseStop); err != nil {
			return err
		}
	}
	state, err = m.Engine.State(ctx, id)
	if err != nil {
		return err
	}
	if state != StateOff && state != StateAbsent {
		return errors.New("Cet îlot n’est pas encore fermé. Rien n’a été modifié. Réessayez.")
	}
	return change()
}
