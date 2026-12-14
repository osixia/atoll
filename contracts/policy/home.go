package policy

import (
	"errors"
	"slices"
)

// HomeGroupOrder orders the archipelagos of the home, by identifier
// (archipelagos.go).
type HomeGroupOrder []string
type HomeEnvironmentOrder []string

func (order HomeGroupOrder) Validate() error {
	if len(order) > MaxArchipelagos {
		return errors.New("ordre des groupes invalide")
	}
	for i, group := range order {
		if !ValidArchipelago(group) || slices.Contains(order[:i], group) {
			return errors.New("ordre des groupes invalide")
		}
	}
	return nil
}

func (order HomeEnvironmentOrder) Validate() error {
	if len(order) > 64 {
		return errors.New("ordre des îlots invalide")
	}
	for i, id := range order {
		if id == "" || len(id) > 64 || slices.Contains(order[:i], id) {
			return errors.New("ordre des îlots invalide")
		}
	}
	return nil
}

func (p Policy) HomeGroupsImposed() bool {
	return p.HomeGroupOrder != nil && (p.Imposed || p.HomeGroupOrder.Imposed)
}

func (p Policy) HomeEnvironmentsImposed() bool {
	return p.HomeEnvironmentOrder != nil && (p.Imposed || p.HomeEnvironmentOrder.Imposed)
}
