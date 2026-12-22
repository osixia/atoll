package policystore

import "github.com/osixia/atoll/contracts/policy"

// MDMRevision is the revision applied of the document of the MDM of kind
// (policy.MDMOrganization, MDMComputer or MDMPerson, then for person), for
// the state given to it (ARCHITECTURE.md 7.3, « Ce que l’ordinateur donne
// au MDM »); for a person added here, that of the copy she holds of the
// document of another, signed for this computer (MDMOrigin names that
// other); 0 for none, or without an MDM.
func (s *Store) MDMRevision(kind, person string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mdm == nil {
		return 0
	}
	d := s.mdm.doc(kind, person)
	if d == nil && kind == policy.MDMPerson {
		// A copy signed for another computer, brought by an export, is
		// named by no revision of this one.
		if c := s.mdm.copies[person]; c != nil && c.checked.For == s.mdm.anchor.Computer {
			d = c
		}
	}
	if d == nil {
		return 0
	}
	return d.checked.Revision
}
