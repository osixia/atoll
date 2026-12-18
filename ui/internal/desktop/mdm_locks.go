package desktop

import (
	"maps"

	"github.com/osixia/atoll/contracts/policy"
)

// mdmLocks are the settings the MDM locks, by their JSON name, for the
// person or for everyone, as osixia-atoll-agent shows them in the policy of
// the person, the configuration of the computer and that of its
// organisation (Locked, ARCHITECTURE.md 8.2): the interface says by them
// who set what the person cannot change (setBy, lib/organization.ts), and
// greys in the administrator mode what the MDM locks for everyone. The
// three documents name their settings apart; nil without an MDM.
// osixia-atoll-agent alone decides: it refuses what they lock whatever the
// interface shows.
func (a *App) mdmLocks() map[string]policy.Lock {
	a.policyMu.Lock()
	defer a.policyMu.Unlock()
	d := a.documents
	if len(d.Policy.Locked)+len(d.Computer.Locked)+len(d.Organization.Locked) == 0 {
		return nil
	}
	locks := map[string]policy.Lock{}
	maps.Copy(locks, d.Organization.Locked)
	maps.Copy(locks, d.Computer.Locked)
	maps.Copy(locks, d.Policy.Locked)
	return locks
}
