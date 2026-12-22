package policy

import (
	"fmt"
	"slices"
)

// The longest the journal of the computer keeps an entry (ARCHITECTURE.md
// 13.2, « Où il est gardé, sur notre ISO »): on our ISO, osixia-atoll-agent
// gives it to journald, beside its limit of size. It is the computer's,
// set by its administrator or its organisation.

// JournalRetentionChoices are the days the journal keeps, about three
// months, six months, one year and two years; no « forever »: the journal
// holds the doings of every person of the computer.
var JournalRetentionChoices = []int{90, 180, 365, 730}

// DefaultJournalRetention is the retention without a configuration.
const DefaultJournalRetention = 365

// JournalDays gives the days the journal of p keeps.
func (p Computer) JournalDays() int {
	if p.JournalRetention != nil {
		return p.JournalRetention.Value
	}
	return DefaultJournalRetention
}

func (p Computer) validateJournalRetention() error {
	if r := p.JournalRetention; r != nil && !slices.Contains(JournalRetentionChoices, r.Value) {
		return fmt.Errorf("durée de conservation du journal invalide : %d jours", r.Value)
	}
	return nil
}
