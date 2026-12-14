package desktop

import (
	"errors"
	"slices"

	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
)

type HomeOrderImposed struct {
	Groups       bool `json:"groups"`
	Environments bool `json:"environments"`
}

// Saved orders and policy defaults may outlive catalog entries. Keep known
// entries once each, and append new entries in their natural order.
func orderedKnown[T comparable](known, preferred, fallback []T) []T {
	allowed, used := map[T]bool{}, map[T]bool{}
	for _, value := range known {
		allowed[value] = true
	}
	result := make([]T, 0, len(known))
	for _, list := range [][]T{preferred, fallback, known} {
		for _, value := range list {
			if allowed[value] && !used[value] {
				result = append(result, value)
				used[value] = true
			}
		}
	}
	return result
}

func (a *App) homeOrder() preferences.HomeOrder {
	user := a.Preferences.HomeOrder()
	var given preferences.HomeOrder
	if a.policy().HomeGroupOrder != nil {
		given.Groups = a.policy().HomeGroupOrder.Value
	}
	if a.policy().HomeEnvironmentOrder != nil {
		given.Environments = a.policy().HomeEnvironmentOrder.Value
	}
	if a.policy().HomeGroupsImposed() {
		user.Groups = nil
	}
	// The order of the islets is never imposed here: only that of the
	// islets of an archipelago of the policy, with it (fixedOrder); an
	// order of the islets the policy gives is a proposal (decided on 18
	// November 2026).
	groups, ids := []string{}, []string{}
	for _, e := range environments.List() {
		ids = append(ids, e.ID)
		group := a.environmentGroup(e.ID)
		if !slices.Contains(groups, group) {
			groups = append(groups, group)
		}
	}
	slices.SortFunc(groups, compareGroups)
	return preferences.HomeOrder{
		Groups: orderedKnown(groups, user.Groups, given.Groups),
		// Those of an archipelago of the policy in its order.
		Environments: a.fixedOrder(orderedKnown(ids, user.Environments, given.Environments)),
	}
}

func (a *App) homeOrderImposed() HomeOrderImposed {
	return HomeOrderImposed{Groups: a.policy().HomeGroupsImposed()}
}

// SetHomeOrder changes display order only; it never reassigns an environment.
func (p *API) SetHomeOrder(order preferences.HomeOrder) error {
	for _, id := range order.Environments {
		if _, ok := environments.Find(id); !ok {
			return errors.New("Îlot inconnu.")
		}
	}
	imposed, current := p.app.homeOrderImposed(), p.app.homeOrder()
	if imposed.Groups && !slices.Equal(order.Groups, current.Groups) || imposed.Environments && !slices.Equal(order.Environments, current.Environments) {
		return errImposed
	}
	user := p.app.Preferences.HomeOrder()
	if !imposed.Groups {
		user.Groups = order.Groups
	}
	if !imposed.Environments {
		user.Environments = order.Environments
	}
	return p.app.Preferences.SetHomeOrder(user)
}
