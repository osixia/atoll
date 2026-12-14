package desktop

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

// The rules of the updates of the computer and of its islets (ARCHITECTURE.md
// 12.9 and 13.3), on the page Mises à jour: each person chooses them while
// the policy does not lock them, osixia-atoll-agent keeping and
// applying the choice; in the administrator mode, the choice is also
// written in that policy, as the default, and its lock locks it as it is.
// Nothing here decides.

// UpdateRules are the rules in force, for the page: the days each may be put
// off, the choices offered, and which of them the policy locks.
type UpdateRules struct {
	policy.UpdateRules
	DeferralChoices []int `json:"deferralChoices"`
	MaxAgeChoices   []int `json:"maxAgeChoices"`
	// CheckHoursChoices are the hours offered between two searches.
	CheckHoursChoices []int `json:"checkHoursChoices"`
}

// updateRules gives the rules of the computer, the same for every person.
func (a *App) updateRules() UpdateRules {
	return UpdateRules{UpdateRules: a.computer().Updates(), DeferralChoices: policy.UpdateDeferralChoices, MaxAgeChoices: policy.UpdateMaxAgeChoices, CheckHoursChoices: policy.UpdateCheckHoursChoices}
}

var errUpdateRule = errors.New("Cette valeur n’est pas proposée.")

// SetComputerUpdateRule, in the administrator mode, sets the rule for this
// computer, for every person.
func (p *API) SetComputerUpdateRule(rule string, days int) error {
	a := p.app
	if err := a.editComputer(func(c *policy.Computer) error {
		setting, choices := c.UpdateRule(rule)
		if choices == nil || !slices.Contains(choices, days) {
			return errUpdateRule
		}
		*setting = &policy.Setting[int]{Value: days, Imposed: true}
		return nil
	}); err != nil {
		return err
	}
	a.refreshIsletPlan()
	return nil
}

// refreshIsletPlan reads the decision of osixia-atoll-agent again, after a change of
// the policy.
func (a *App) refreshIsletPlan() {
	if a.Agent == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, plan, err := a.Agent.IsletUpdates(ctx, nil); err == nil {
		a.setIsletPlan(plan)
	}
}
