package policy

import (
	"fmt"
	"slices"
)

// The rules of the updates of the computer and of its islets published by a
// publisher (ARCHITECTURE.md 12.9 and 13.3): how long their download may
// be put off, the age past which nothing may be put off any more. They are the computer's, set by its administrator, the same
// for every person; osixia-atoll-agent applies them.

// UpdateDeferralChoices are the days a download may be put off, 0 for
// never: those the page Mises à jour offers.
var UpdateDeferralChoices = []int{0, 1, 3, 7, 14, 30}

// UpdateMaxAgeChoices are the days, since a new version was first seen,
// past which it is overdue: nothing more may be put off long, and the person
// is told so.
var UpdateMaxAgeChoices = []int{7, 14, 30, 60, 90}

// UpdateCheckHoursChoices are the hours between two searches of the updates
// of the computer and of its islets (ARCHITECTURE.md 13.3, « Quand
// chercher »).
var UpdateCheckHoursChoices = []int{1, 3, 6, 12, 24}

// UpdateInstallDaysChoices are the days to restart in once an update of the
// system is ready, past which no islet opens until then (ARCHITECTURE.md
// 13.3, « Délai pour redémarrer »); 0, without a setting too: never.
var UpdateInstallDaysChoices = []int{0, 1, 3, 7, 14, 30}

func (p Computer) InstallDays() int {
	if s := p.UpdateInstallDays; s != nil && slices.Contains(UpdateInstallDaysChoices, s.Value) {
		return s.Value
	}
	return 0
}

// A trial boot must always have a finite deadline.
var UpdateBootMinutesChoices = []int{2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

const DefaultUpdateBootMinutes = 5

func (p Computer) BootMinutes() int {
	if s := p.UpdateBootMinutes; s != nil && slices.Contains(UpdateBootMinutesChoices, s.Value) {
		return s.Value
	}
	return DefaultUpdateBootMinutes
}

// ReturnAllowed is checked by the agent before the computer goes back to
// the version of the system before (ARCHITECTURE.md 13.3, « Régressions
// découvertes tard »).
func (p Computer) ReturnAllowed() bool { return p.UpdateReturn == nil || p.UpdateReturn.Value }

// The rules without a policy.
const (
	DefaultUpdateDeferral   = 7
	DefaultUpdateMaxAge     = 30
	DefaultUpdateCheckHours = 12
)

// UpdateRules are the rules in force, the defaults for those the policy
// does not give.
type UpdateRules struct {
	DownloadDeferral int `json:"downloadDeferral"`
	MaxAge           int `json:"maxAge"`
	// CheckHours are the hours between two searches.
	CheckHours int `json:"checkHours"`
}

// Updates gives the rules of the computer p: those it gives, else the
// defaults.
func (p Computer) Updates() UpdateRules {
	rule := func(s *Setting[int], fallback int) int {
		if s != nil {
			return s.Value
		}
		return fallback
	}
	return UpdateRules{DownloadDeferral: rule(p.UpdateDownloadDeferral, DefaultUpdateDeferral),
		MaxAge:     rule(p.UpdateMaxAge, DefaultUpdateMaxAge),
		CheckHours: rule(p.UpdateCheckHours, DefaultUpdateCheckHours)}
}

// The rules of the updates, by name.
const (
	RuleDownloadDeferral = "downloadDeferral"
	RuleMaxAge           = "maxAge"
	RuleCheckHours       = "checkHours"
	RuleBootMinutes      = "bootMinutes"
	RuleInstallDays      = "installDays"
)

// UpdateRule gives the setting of the rule name in p, and its choices; nil
// choices for a rule unknown.
func (p *Computer) UpdateRule(name string) (**Setting[int], []int) {
	switch name {
	case RuleDownloadDeferral:
		return &p.UpdateDownloadDeferral, UpdateDeferralChoices
	case RuleMaxAge:
		return &p.UpdateMaxAge, UpdateMaxAgeChoices
	case RuleInstallDays:
		return &p.UpdateInstallDays, UpdateInstallDaysChoices
	case RuleBootMinutes:
		return &p.UpdateBootMinutes, UpdateBootMinutesChoices
	case RuleCheckHours:
		return &p.UpdateCheckHours, UpdateCheckHoursChoices
	}
	return nil, nil
}

func (p Computer) validateUpdates() error {
	if s := p.UpdateDownloadDeferral; s != nil && !slices.Contains(UpdateDeferralChoices, s.Value) {
		return fmt.Errorf("report des mises à jour invalide : %d jours", s.Value)
	}
	if s := p.UpdateMaxAge; s != nil && !slices.Contains(UpdateMaxAgeChoices, s.Value) {
		return fmt.Errorf("délai maximal des mises à jour invalide : %d jours", s.Value)
	}
	if s := p.UpdateInstallDays; s != nil && !slices.Contains(UpdateInstallDaysChoices, s.Value) {
		return fmt.Errorf("délai pour redémarrer après une mise à jour invalide : %d jours", s.Value)
	}
	if s := p.UpdateBootMinutes; s != nil && !slices.Contains(UpdateBootMinutesChoices, s.Value) {
		return fmt.Errorf("délai de retour à la version précédente invalide (%d minutes)", s.Value)
	}
	if s := p.UpdateCheckHours; s != nil && !slices.Contains(UpdateCheckHoursChoices, s.Value) {
		return fmt.Errorf("fréquence de recherche des mises à jour invalide : %d heures", s.Value)
	}
	return nil
}
