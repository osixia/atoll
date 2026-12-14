package environments

import (
	"context"
	"errors"

	"github.com/osixia/atoll/contracts/backups"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type resetEngine interface {
	ResetIslet(context.Context, string, string) error
}

// Reset restores installed content, without changing host permissions or the
// machine's identity. It shares the open/close operation lock with backups.
func (m *Manager) ResetIslet(ctx context.Context, id, reference string, completed ...func() error) error {
	e, ok := Find(id)
	if !ok || !e.Imported || !e.Backupable {
		return errors.New("Cet îlot ne peut pas être réinitialisé.")
	}
	engine, ok := m.Engine.(resetEngine)
	if !ok {
		return errors.New("La réinitialisation n’est pas disponible.")
	}
	err := m.StopThenChange(ctx, id, OperationResetting, func() error {
		if err := engine.ResetIslet(ctx, id, reference); err != nil {
			return err
		}
		for _, done := range completed {
			if err := done(); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		m.setFailed(id, false)
	}
	return err
}

func (l *Libvirt) ResetIslet(ctx context.Context, id, reference string) error {
	// Over the reference osixia-atoll-agent verified, never the path given here.
	_, err := l.managedCall(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_RESET)
	return err
}

func (s *Simulated) ResetIslet(ctx context.Context, id, _ string) error {
	return s.SaveBackup(ctx, id, backups.BeforeReset)
}
