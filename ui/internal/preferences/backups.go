package preferences

import (
	"errors"

	"github.com/osixia/atoll/contracts/policy"
)

// EnvironmentBackups returns the automatic backups the person chose for an
// islet, and whether they chose.
func (s *Store) EnvironmentBackups(id string) (policy.AutomaticBackups, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.values.EnvironmentBackups[id]
	return b, ok
}

// SetEnvironmentBackups changes and saves the automatic backups of an islet.
func (s *Store) SetEnvironmentBackups(id string, b policy.AutomaticBackups) error {
	if id == "" || len(id) > 64 {
		return errors.New("Îlot inconnu.")
	}
	if err := b.Validate(); err != nil {
		return errors.New("Choisissez entre 1 et 20 sauvegardes automatiques.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.EnvironmentBackups == nil {
		s.values.EnvironmentBackups = map[string]policy.AutomaticBackups{}
	}
	s.values.EnvironmentBackups[id] = b
	if err := s.save(); err != nil {
		return errors.New("Le choix est fait mais n’a pas pu être enregistré.")
	}
	return nil
}
