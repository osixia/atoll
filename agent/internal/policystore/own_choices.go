package policystore

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"path/filepath"
	"reflect"
	"slices"

	"github.com/osixia/atoll/contracts/policy"
)

// ownChoicesFile keeps, for each person, the settings of their policy and
// of the computer (policy.OwnChoiceKey) the MDM locked for everyone since their vault last opened
// (ARCHITECTURE.md 8.2, « Qui verrouille »): their own choices of these
// settings, in their vault, are cleared at its next opening. Outside the
// vaults, of root alone, one file written whole.
const ownChoicesFile = "own-choices.json"

// maxOwnChoicesBytes bounds the file: maxPeople people, each with every
// setting of a policy at most.
const maxOwnChoicesBytes = 4 << 20

// loadOwnChoices reads the settings to clear for each person. Missing,
// none. Unreadable, it refuses the start, as the other files of the store:
// going on would let the choices come back. A person or a setting no
// longer known is left out, said.
func loadOwnChoices(path string) (map[string][]string, error) {
	data, err := readPrivate(path, maxOwnChoicesBytes)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return map[string][]string{}, nil
	}
	var read map[string][]string
	if err := json.Unmarshal(data, &read); err != nil {
		return nil, err
	}
	if len(read) > maxPeople {
		return nil, errors.New("too many people")
	}
	out := map[string][]string{}
	for person, keys := range read {
		if !validPerson(person) {
			log.Printf("policy: own choices to clear: person not valid, left out")
			continue
		}
		var kept []string
		for _, key := range keys {
			if policy.OwnChoiceKey(key) && !slices.Contains(kept, key) {
				kept = append(kept, key)
			}
		}
		if len(kept) != len(keys) {
			log.Printf("policy: own choices to clear for %s: settings unknown left out", person)
		}
		if len(kept) > 0 {
			slices.Sort(kept)
			out[person] = kept
		}
	}
	return out, nil
}

// writeOwnChoices replaces the file by own, removed when empty.
func (s *Store) writeOwnChoices(own map[string][]string) error {
	path := filepath.Join(s.dir, ownChoicesFile)
	if len(own) == 0 {
		return write(path, nil, true)
	}
	data, err := json.Marshal(own)
	if err != nil {
		return err
	}
	if len(data) > maxOwnChoicesBytes {
		return errors.New("own choices to clear: too large")
	}
	return writeBytes(path, data)
}

// lockedForAllSince gives, by person, the settings next locks for everyone
// that former did not: those whose own choices are to clear. A person added
// here who holds a copy of a document of the MDM counts too: the settings
// an import brings her may hold choices older than its locks.
func lockedForAllSince(former, next *mdmState) map[string][]string {
	added := map[string][]string{}
	if next == nil {
		return added
	}
	people := slices.AppendSeq(slices.Collect(maps.Keys(next.people)), maps.Keys(next.copies))
	slices.Sort(people)
	for _, person := range slices.Compact(people) {
		layer := next.personLayer(person)
		var before map[string]policy.Lock
		if l := former.personLayer(person); l != nil {
			before = l.Locks
		}
		for key, lock := range layer.Locks {
			if lock == policy.LockAll && before[key] != policy.LockAll && policy.PolicySettingKey(key) {
				added[person] = append(added[person], key)
			}
		}
	}
	return added
}

// addressesLockedSince are the settings of the computer next locks for
// everyone, that former did not, and that go with a choice of each person:
// the fixed addresses, and the entry of one when forbidden.
func addressesLockedSince(former, next *mdmState) []string {
	layer := next.computerLayer()
	if layer == nil {
		return nil
	}
	forbids := func(l *policy.MDMLayer[policy.Computer]) bool {
		return l != nil && l.Locks[policy.LocalAddressesLock] == policy.LockAll && !l.Document.LocalAddressesAllowed()
	}
	before := former.computerLayer()
	var keys []string
	// A list changed under its lock may stand on another card.
	if given := layer.Document.FixedAddresses; given != nil && layer.Locks[policy.FixedAddressesLock] == policy.LockAll &&
		(before == nil || before.Locks[policy.FixedAddressesLock] != policy.LockAll || !reflect.DeepEqual(before.Document.FixedAddresses, given)) {
		keys = append(keys, policy.FixedAddressesLock)
	}
	if forbids(layer) && !forbids(before) {
		keys = append(keys, policy.LocalAddressesLock)
	}
	return keys
}

// recordOwnChoices adds to the settings to clear those next locks for
// everyone anew, written before next is published: a cut after it loses
// none. It gives back how to undo it, for a publication that did not
// commit. The caller holds s.mu.
func (s *Store) recordOwnChoices(next *mdmState) (undo func(), err error) {
	added := lockedForAllSince(s.mdm, next)
	if keys := addressesLockedSince(s.mdm, next); len(keys) > 0 {
		everyone := slices.AppendSeq(slices.Collect(maps.Keys(s.people)), maps.Keys(next.people))
		if s.everyone != nil {
			everyone = append(everyone, s.everyone()...)
		}
		slices.Sort(everyone)
		for _, person := range slices.Compact(everyone) {
			if validPerson(person) {
				added[person] = append(added[person], keys...)
			}
		}
	}
	if len(added) == 0 {
		return func() {}, nil
	}
	before := s.own
	own := map[string][]string{}
	for person, keys := range before {
		own[person] = slices.Clone(keys)
	}
	for person, keys := range added {
		for _, key := range keys {
			if !slices.Contains(own[person], key) {
				own[person] = append(own[person], key)
			}
		}
		slices.Sort(own[person])
	}
	// Bounded: past maxPeople, the people the MDM no longer names go, said.
	if len(own) > maxPeople {
		for person := range own {
			if next.personDoc(person) == nil {
				delete(own, person)
				log.Printf("policy: own choices to clear for %s dropped: too many people", person)
			}
		}
	}
	if err := s.writeOwnChoices(own); err != nil {
		return nil, fmt.Errorf("own choices to clear: %w", err)
	}
	s.own = own
	return func() {
		if err := s.writeOwnChoices(before); err != nil {
			log.Printf("policy: own choices to clear not put back: %v", err)
			return
		}
		s.own = before
	}, nil
}

// OwnChoicesToClear gives the settings of person the MDM locked for
// everyone since their vault last opened, sorted; none, nil. Their own
// choices of these settings are cleared at the opening of their vault,
// then told done (OwnChoicesCleared). A setting relaxed meanwhile stays: it
// was locked for everyone in between.
func (s *Store) OwnChoicesToClear(person string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.own[person])
}

// OwnChoicesCleared drops keys from the settings to clear of person, once
// their choices are cleared; those added meanwhile stay.
func (s *Store) OwnChoicesCleared(person string, keys []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := slices.DeleteFunc(slices.Clone(s.own[person]), func(key string) bool { return slices.Contains(keys, key) })
	if len(kept) == len(s.own[person]) {
		return nil
	}
	own := maps.Clone(s.own)
	if len(kept) == 0 {
		delete(own, person)
	} else {
		own[person] = kept
	}
	if err := s.writeOwnChoices(own); err != nil {
		return err
	}
	s.own = own
	return nil
}
