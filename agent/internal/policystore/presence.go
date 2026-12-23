package policystore

import (
	"maps"
	"slices"

	"github.com/osixia/atoll/contracts/policy"
)

// PresenceChange is a policy about to be written for Person that no longer
// imposes islets the one in force, Former, imposes (Lifted, their keys), or
// refuses islets it did not (Forbidden).
type PresenceChange struct {
	Person       string
	Former, Next policy.Policy
	Lifted       []string
	Forbidden    []policy.Named
	// Organization: it comes from the MDM, otherwise from the
	// administrator, who confirmed (Confirmed) that the islets it withdraws
	// are erased.
	Organization, Confirmed bool
}

// OnPresenceLifted has record told of each such policy once it is wholly
// checked and before it is written: what it notes outlives a cut, and it
// checks the policy in force again before acting on it. An error refuses
// the policy; undo is called when it could not be written. Neither the
// start of osixia-atoll-agent, nor a person chosen or removed, nor the copy of the rules
// of another person tells anything. record runs under the lock of the
// store and must not reenter it.
func (s *Store) OnPresenceLifted(record func(PresenceChange) (undo func(), err error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.presence = record
}

// WithPresence serializes a withdrawal check with OnPresenceLifted and
// publication of the policy. check may read and clear the withdrawal mark,
// but must not call the store, close an islet or erase its files.
func (s *Store) WithPresence(person string, check func(policy.Policy) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return check(s.personNow(person))
}

// presenceLifted tells record that next takes the place of former for
// person, when it lifts or refuses something. No refusal of the
// administrator comes back from under the MDM: a lock for everyone clears it
// (clearLockedForAll), and without one it holds. The caller holds s.mu.
func (s *Store) presenceLifted(person string, former, next policy.Policy, organization, confirmed bool) (func(), error) {
	lifted, forbidden := policy.LiftedIslets(former, next), policy.ForbiddenIslets(former, next)
	if s.presence == nil || len(lifted) == 0 && len(forbidden) == 0 {
		return func() {}, nil
	}
	return s.presence(PresenceChange{Person: person, Former: former, Next: next, Lifted: lifted, Forbidden: forbidden, Organization: organization, Confirmed: confirmed})
}

// presenceLiftedByMDM is presenceLifted for every person, next taking the
// place of the documents of the MDM. The caller holds s.mu.
func (s *Store) presenceLiftedByMDM(next *mdmState) (func(), error) {
	var undos []func()
	undo := func() {
		for _, u := range undos {
			u()
		}
	}
	people := map[string]bool{}
	for person := range s.people {
		people[person] = true
	}
	for person := range next.people {
		people[person] = true
	}
	for person := range next.copies {
		people[person] = true
	}
	for _, person := range slices.Sorted(maps.Keys(people)) {
		u, err := s.presenceLifted(person, s.personNow(person), policy.ResolvePolicy(s.people[person], next.personLayer(person)), true, true)
		if err != nil {
			undo()
			return nil, err
		}
		undos = append(undos, u)
	}
	return undo, nil
}
