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
// off and the choices offered.
type UpdateRules struct {
	policy.UpdateRules
	DeferralChoices []int `json:"deferralChoices"`
	MaxAgeChoices   []int `json:"maxAgeChoices"`
	// CheckHoursChoices are the hours offered between two searches.
	CheckHoursChoices  []int `json:"checkHoursChoices"`
	BootMinutes        int   `json:"bootMinutes"`
	BootMinutesChoices []int `json:"bootMinutesChoices,omitempty"`
	// InstallDays are the days to restart in once an update of the system is
	// ready, 0 for never; on our ISO alone, as BootMinutes.
	InstallDays        int   `json:"installDays"`
	InstallDaysChoices []int `json:"installDaysChoices,omitempty"`
}

// updateRules gives the rules of the computer, the same for every person.
func (a *App) updateRules() UpdateRules {
	c := a.computer()
	rules := UpdateRules{UpdateRules: c.Updates(), DeferralChoices: policy.UpdateDeferralChoices, MaxAgeChoices: policy.UpdateMaxAgeChoices, CheckHoursChoices: policy.UpdateCheckHoursChoices}
	if a.onISO() {
		rules.BootMinutes = c.BootMinutes()
		rules.BootMinutesChoices = policy.UpdateBootMinutesChoices
		rules.InstallDays = c.InstallDays()
		rules.InstallDaysChoices = policy.UpdateInstallDaysChoices
	}
	return rules
}

var errUpdateRule = errors.New("Cette valeur n’est pas proposée.")

// SetComputerUpdateRule, in the administrator mode, sets the rule for this
// computer, for every person, even one it imposed before (ARCHITECTURE.md 8.2).
func (p *API) SetComputerUpdateRule(rule string, value int) error {
	a := p.app
	if err := a.editComputer(func(c *policy.Computer) error {
		setting, choices := c.UpdateRule(rule)
		if choices == nil || !slices.Contains(choices, value) {
			return errUpdateRule
		}
		if isoRule(rule) && !a.onISO() {
			return errUpdateRule
		}
		*setting = &policy.Setting[int]{Value: value}
		return nil
	}); err != nil {
		return err
	}
	if !isoRule(rule) {
		a.refreshIsletPlan()
	}
	return nil
}

// isoRule tells a rule of the system of our ISO alone, without effect on the
// plan of the downloads.
func isoRule(rule string) bool {
	return rule == policy.RuleBootMinutes || rule == policy.RuleInstallDays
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

// SetComputerLimit changes a bounded setting for everyone on this computer.
func (p *API) SetComputerLimit(name string, value int) error {
	return p.app.editComputer(func(c *policy.Computer) error { return c.SetLimit(name, value) })
}

// SetPolicyLimit, in the administrator mode, changes a bounded setting of
// the policy of the person open (portalMinutes, backupHours), imposed;
// osixia-atoll-agent checks it again.
func (p *API) SetPolicyLimit(name string, value int) error {
	return p.app.editPolicy(func(c *policy.Policy) error { return c.SetLimit(name, value) })
}
