package desktop

import (
	"slices"

	"github.com/osixia/atoll/contracts/policy"
)

// JournalRetention is the longest the journal of the computer keeps an
// entry, in days, and the choices offered (ARCHITECTURE.md 13.2).
type JournalRetention struct {
	Days    int   `json:"days"`
	Choices []int `json:"choices"`
}

// journalRetention is nil out of our ISO, where the journal is the
// person's Linux's.
func (a *App) journalRetention() *JournalRetention {
	if !a.personsAddable() {
		return nil
	}
	return &JournalRetention{Days: a.computer().JournalDays(), Choices: policy.JournalRetentionChoices}
}

// SetJournalRetention, in the administrator mode, sets the longest the
// journal keeps an entry; osixia-atoll-agent decides, refusing a value not
// offered or one an MDM locks, and gives it to journald.
func (p *API) SetJournalRetention(days int) error {
	if !slices.Contains(policy.JournalRetentionChoices, days) {
		return errBatteryRule
	}
	return p.app.editComputer(func(c *policy.Computer) error {
		c.JournalRetention = &policy.Setting[int]{Value: days}
		return nil
	})
}
