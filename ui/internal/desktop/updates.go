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
	CheckHoursChoices       []int `json:"checkHoursChoices"`
	BootMinutes             int   `json:"bootMinutes"`
	BootMinutesChoices      []int `json:"bootMinutesChoices,omitempty"`
	InstallDeferralImposed  bool  `json:"installDeferralImposed"`
	MaxAgeImposed           bool  `json:"maxAgeImposed"`
	BootMinutesImposed      bool  `json:"bootMinutesImposed"`
	DownloadDeferralImposed bool  `json:"downloadDeferralImposed"`
	CheckHoursImposed       bool  `json:"checkHoursImposed"`
}

// updateRules gives the rules of the computer, the same for every person.
func (a *App) updateRules() UpdateRules {
	c := a.computer()
	rules := UpdateRules{UpdateRules: c.Updates(), DeferralChoices: policy.UpdateDeferralChoices, MaxAgeChoices: policy.UpdateMaxAgeChoices, CheckHoursChoices: policy.UpdateCheckHoursChoices}
	rules.MaxAgeImposed = policy.Imposed(c.UpdateMaxAge, c.Imposed)
	rules.DownloadDeferralImposed = policy.Imposed(c.UpdateDownloadDeferral, c.Imposed)
	rules.CheckHoursImposed = policy.Imposed(c.UpdateCheckHours, c.Imposed)
	if a.onISO() {
		rules.InstallDeferralImposed = policy.Imposed(c.UpdateInstallDeferral, c.Imposed)
		rules.BootMinutes = c.BootMinutes()
		rules.BootMinutesChoices = policy.UpdateBootMinutesChoices
		rules.BootMinutesImposed = policy.Imposed(c.UpdateBootMinutes, c.Imposed)
	}
	return rules
}

var errUpdateRule = errors.New("Cette valeur n’est pas proposée.")

// SetComputerUpdateRule, in the administrator mode, sets the rule for this
// computer, for every person.
func (p *API) SetComputerUpdateRule(rule string, value int) error {
	a := p.app
	if err := a.editComputer(func(c *policy.Computer) error {
		setting, choices := c.UpdateRule(rule)
		if choices == nil || !slices.Contains(choices, value) {
			return errUpdateRule
		}
		if (rule == policy.RuleBootMinutes || rule == policy.RuleInstallDeferral) && !a.onISO() {
			return errUpdateRule
		}
		// A rule the organization imposed stays as it is (osixia-atoll-agent
		// refuses it too); the administrator's own choice does not lock
		// it, so that it may change it again.
		if policy.Imposed(*setting, c.Imposed) {
			return errUpdateRule
		}
		*setting = &policy.Setting[int]{Value: value}
		return nil
	}); err != nil {
		return err
	}
	if rule != policy.RuleBootMinutes {
		a.refreshIsletPlan()
	}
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

// SetComputerLimit changes a bounded setting for everyone on this computer.
func (p *API) SetComputerLimit(name string, value int) error {
	return p.app.editComputer(func(c *policy.Computer) error { return c.SetLimit(name, value) })
}
