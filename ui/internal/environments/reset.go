package environments

import (
	"context"
	"errors"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type resetEngine interface {
	ResetIslet(context.Context, string, string) error
}

// Reset restores installed content and discards the islet's previous points.
// It shares the open/close operation lock with backups.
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
	_, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_RESET, Environment: id, ConfirmIsletReset: true})
	return err
}

func (s *Simulated) ResetIslet(ctx context.Context, id, _ string) error {
	if err := s.wait(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.backups, id)
	return nil
}
