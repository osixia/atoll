package policystore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
)

// Anchor keeps what the documents reached where an older copy of the disk
// cannot give it back (admin.Admin, floors.go; ARCHITECTURE.md 6.0.1,
// « Protection contre le retour arrière »).
type Anchor interface {
	Protect(group string, facts map[string]uint64, lasting bool) error
	Lower(group string, from, to map[string]uint64) error
	Raise(group string, facts map[string]uint64)
}

const anchorGroup = "policies"

// Protect compares the documents read at Open to what this computer had
// reached, and has every change follow it from now on.
func (s *Store) Protect(anchor Anchor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.anchor = anchor
	// What is read may not last yet, a write before having failed to be
	// flushed.
	err := syncDir(s.dir)
	return errors.Join(err, anchor.Protect(anchorGroup, s.facts(s.mdm), err == nil))
}

// facts are what only goes up, but for a document of a key revoked since or
// a CA no longer named: the revision of each document of the MDM m, of the
// lists of its CAs, the date of its organization file, and how many
// publisher keys the administrator revoked, which are only ever added. The
// settings made on this computer have no revision, nor have the copies held
// by people added here (mdm_copy.go). Once a document of a lower revision
// took the place of one of a key revoked or of a CA gone, the older set put
// back alone shows nothing lower; the whole disk put back does, by the
// counter. The caller holds s.mu.
func (s *Store) facts(m *mdmState) map[string]uint64 {
	facts := map[string]uint64{}
	reached := func(name string, n uint64) {
		if n > facts[name] {
			facts[name] = n
		}
	}
	reached("organization/revoked", uint64(len(s.organization.RevokedKeys)))
	if m == nil {
		return facts
	}
	document := func(d *mdmDoc) {
		if d != nil {
			reached("mdm/"+floorID(d.checked.Kind, d.checked.Person), d.checked.Revision)
		}
	}
	document(m.organization)
	document(m.computer)
	for _, d := range m.people {
		document(d)
	}
	// Whatever its key became: a return leaves the document lower.
	for id, f := range s.floors {
		reached("mdm/"+id, f.Revision)
	}
	if m.file != nil && m.file.SignedUnix > 0 {
		reached("mdm/file", uint64(m.file.SignedUnix))
	}
	for id := range m.lists.Raw() {
		key, err := hex.DecodeString(id)
		if err != nil {
			continue
		}
		n := uint64(math.MaxUint64)
		if number := m.lists.Number(key); number.IsUint64() {
			n = number.Uint64()
		}
		print := sha256.Sum256(key)
		reached("mdm/list/"+hex.EncodeToString(print[:16]), n)
	}
	return facts
}

// publish is publishMDM, the anchor following it: lowered before, raised
// once the set lasts. The caller holds s.mu.
func (s *Store) publish(next *mdmState) (bool, error) {
	if s.anchor == nil {
		return s.publishMDM(next)
	}
	from, to := s.facts(s.mdm), s.facts(next)
	if err := s.anchor.Lower(anchorGroup, from, to); err != nil {
		return false, err
	}
	committed, err := s.publishMDM(next)
	switch {
	case !committed:
		s.anchor.Raise(anchorGroup, from)
	case err == nil:
		s.anchor.Raise(anchorGroup, to)
	}
	return committed, err
}
