package desktop

import "github.com/osixia/atoll/contracts/policy"

// SetSecureJournal turns the secure journal of this computer on or off
// (ARCHITECTURE.md 13.2, « Journal sécurisé »), in the administrator
// mode; osixia-atoll-agent decides, refusing it against a lock of the MDM,
// and seals the journal or stops.
func (p *API) SetSecureJournal(on bool) error {
	return p.app.editComputer(func(c *policy.Computer) error {
		c.SecureJournal = &policy.Setting[bool]{Value: on}
		return nil
	})
}

// secureJournal is whether the secure journal is on, nil out of our ISO,
// where it does not exist.
func (a *App) secureJournal() *bool {
	if !a.personsAddable() {
		return nil
	}
	on := a.computer().SecureJournalOn()
	return &on
}
