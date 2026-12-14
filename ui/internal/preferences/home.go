package preferences

import (
	"errors"
	"slices"

	"github.com/osixia/atoll/contracts/policy"
)

// HomeOrder only changes presentation, never group membership or startup order.
// Partial lists let new environments and groups appear after the saved entries.
type HomeOrder struct {
	Groups       []string `json:"archipelagos"`
	Environments []string `json:"environments"`
}

func validHomeOrder(order HomeOrder) bool {
	if len(order.Groups) > policy.MaxArchipelagos || len(order.Environments) > 64 {
		return false
	}
	for i, group := range order.Groups {
		if !policy.ValidArchipelago(group) || slices.Contains(order.Groups[:i], group) {
			return false
		}
	}
	for i, id := range order.Environments {
		if id == "" || len(id) > 64 || slices.Contains(order.Environments[:i], id) {
			return false
		}
	}
	return true
}

func cloneHomeOrder(order HomeOrder) HomeOrder {
	return HomeOrder{Groups: append([]string{}, order.Groups...), Environments: append([]string{}, order.Environments...)}
}

func (s *Store) HomeOrder() HomeOrder {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneHomeOrder(s.values.HomeOrder)
}

func (s *Store) SetHomeOrder(order HomeOrder) error {
	if !validHomeOrder(order) {
		return errors.New("Ordre de l’accueil invalide.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values.HomeOrder = cloneHomeOrder(order)
	if err := s.save(); err != nil {
		return errors.New("L’ordre de l’accueil a changé mais n’a pas pu être enregistré.")
	}
	return nil
}
