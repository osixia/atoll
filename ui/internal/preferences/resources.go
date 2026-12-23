package preferences

import "errors"

// Resources are the memory and the processors chosen on this computer for
// an environment, 0 for the value it would have without a choice. Base keeps
// what its VM had before the first choice, which a VM of scripts/vm.sh
// does not otherwise remember once its definition is changed.
type Resources struct {
	MemoryMiB     int `json:"memoryMiB,omitempty"`
	CPUs          int `json:"cpus,omitempty"`
	BaseMemoryMiB int `json:"baseMemoryMiB,omitempty"`
	BaseCPUs      int `json:"baseCPUs,omitempty"`
}

// MaxMemoryMiB and MaxCPUs bound what a choice may hold, whatever the
// computer: 1 TiB and 1 024 processors.
const (
	MaxMemoryMiB = 1 << 20
	MaxCPUs      = 1024
)

// EnvironmentResources returns the resources chosen for an environment.
func (s *Store) EnvironmentResources(id string) Resources {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values.EnvironmentResources[id]
}

func (r Resources) validate(id string) error {
	if id == "" || len(id) > 64 {
		return errors.New("Îlot inconnu.")
	}
	for _, v := range []int{r.MemoryMiB, r.BaseMemoryMiB} {
		if v < 0 || v > MaxMemoryMiB {
			return errors.New("Mémoire invalide.")
		}
	}
	for _, v := range []int{r.CPUs, r.BaseCPUs} {
		if v < 0 || v > MaxCPUs {
			return errors.New("Nombre de processeurs invalide.")
		}
	}
	return nil
}

// SetEnvironmentResources changes and saves the resources chosen for an
// environment; the change is kept in memory even when it cannot be saved.
func (s *Store) SetEnvironmentResources(id string, r Resources) error {
	if err := r.validate(id); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values.EnvironmentResources == nil {
		s.values.EnvironmentResources = map[string]Resources{}
	}
	if r == (Resources{}) {
		delete(s.values.EnvironmentResources, id)
	} else {
		s.values.EnvironmentResources[id] = r
	}
	if err := s.save(); err != nil {
		return errors.New("Les ressources sont choisies mais n’ont pas pu être enregistrées.")
	}
	return nil
}
