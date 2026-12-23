package desktop

import (
	"context"
	"regexp"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/policy"
)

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

// journalKey is a verification key as journalctl gives it, which CodeQR
// draws as it is.
var journalKey = regexp.MustCompile(`^[0-9a-f]{6}(-[0-9a-f]{6}){3}/[0-9a-f]{1,16}-[0-9a-f]{1,16}$`)

// TakeJournalKey gives the verification key of the secure journal, in the
// administrator mode, once: shown to be noted, never kept here. The agent
// may still be sealing the journal, which it waits for.
func (p *API) TakeJournalKey() (string, error) {
	var key string
	err := p.adminCallFor(agentipc.SlowRequestTime, func(ctx context.Context) error {
		var err error
		key, err = p.app.Agent.TakeJournalKey(ctx)
		return err
	})
	return key, err
}

// journalKeyWaiting tells that this key waits to be shown.
func (a *App) journalKeyWaiting() bool { return a.Agent != nil && a.Agent.JournalKeyWaiting() }
