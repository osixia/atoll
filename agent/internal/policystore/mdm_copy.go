package policystore

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/policy"
)

// A person added here, from a model or an import, on a computer an MDM
// manages, holds the rules of the MDM of the person copied
// (ARCHITECTURE.md 8.2, « Personne ajoutée sur place, avec un MDM »): the
// document of that person, kept as signed under mdm/copies/<person>.json,
// checked as the others at each start (its signature, its chain), its own
// fields naming the person copied and the computer it was signed for:
// this one, or another of the organization for a person imported from it.
// Valid there alone, for a person who has no document of her own: the
// first the MDM gives her takes its place in the same set published
// (mdmState.set). The person copied removed, the copy stays.

const copiesDir = "copies"

// personDoc is the document of the MDM that holds person: her own, else
// the copy she holds; nil without.
func (m *mdmState) personDoc(person string) *mdmDoc {
	if m == nil {
		return nil
	}
	if d := m.people[person]; d != nil {
		return d
	}
	return m.copies[person]
}

// readCopies reads and checks again the copies kept into m: a copy that
// does not check, or held by a person who has her own document, refuses
// the start, as a document that does not check.
func (s *Store) readCopies(m *mdmState) error {
	dir := filepath.Join(s.dir, mdmDir, copiesDir)
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errMDMInvalid
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries)+len(m.people) > maxPeople {
		return errors.New("MDM: too many people")
	}
	for _, e := range entries {
		person, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !validPerson(person) || !e.Type().IsRegular() || m.people[person] != nil {
			return fmt.Errorf("%q inattendu", e.Name())
		}
		raw, err := readPrivate(filepath.Join(dir, e.Name()), policy.MaxMDMDocument)
		if err != nil || raw == nil {
			return errors.Join(errMDMInvalid, err)
		}
		c, err := policy.ReadKeptCopiedMDM(raw, m.anchor)
		if err != nil {
			return fmt.Errorf("personne %s : %w", person, err)
		}
		if c.Kind != policy.MDMPerson {
			return errMDMInvalid
		}
		m.copies[person] = &mdmDoc{raw: raw, checked: c}
	}
	return nil
}

// MDMDocument is the document of the MDM that holds person, as signed:
// her own or the copy she holds; nil without an MDM or without one. An
// export carries it for a copy at the import.
func (s *Store) MDMDocument(person string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.mdm.personDoc(person); d != nil {
		return bytes.Clone(d.raw)
	}
	return nil
}

// MDMOrigin tells what the MDM knows of person, for the state given to
// it: local, it gave her no document of her own; copiedFrom, the person
// whose document of the MDM she holds, as the MDM names her, empty
// without.
func (s *Store) MDMOrigin(person string) (local bool, copiedFrom string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mdm == nil {
		return true, ""
	}
	if s.mdm.people[person] != nil {
		return false, ""
	}
	if d := s.mdm.copies[person]; d != nil && d.checked.For == s.mdm.anchor.Computer {
		return true, d.checked.Person
	}
	return true, ""
}

// ImportPersonFrom is ImportPerson for a person added here from another
// (a model, a duplication, an import), raw the document of the MDM the
// other held, as signed, nil without: on a computer an MDM manages, she
// holds a copy of it, then p is kept as the administrator's over it, what
// the copy locks staying. raw is untrusted: it holds only if it checks
// under the CAs of this computer, not revoked by the lists kept (its
// dates were checked when the MDM gave it), for this computer or, carried
// by an export, for another (ARCHITECTURE.md 8.2); for this one, not
// older than the document this computer keeps of the same person, which
// is copied in its place, a revision never compared from one computer to
// another. Otherwise she has only the rules of the administrator, which p
// gives. She keeps a document of her own the MDM gave her. It reports
// whether the copy held.
func (s *Store) ImportPersonFrom(person string, p policy.Policy, raw []byte) (copied bool, err error) {
	if !validPerson(person) {
		return false, errors.New("Personne inconnue.")
	}
	if raw != nil {
		if copied, err = s.copyMDM(person, raw); err != nil {
			return false, err
		}
	}
	_, err = s.ImportPerson(person, p)
	return copied, err
}

// copyMDM gives person the copy of raw, when it holds (ImportPersonFrom):
// written with the whole set of the MDM, by a single rename.
func (s *Store) copyMDM(person string, raw []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mdm == nil || s.mdm.people[person] != nil {
		return false, nil
	}
	c, err := readCopy(raw, s.mdm.anchor, s.mdm.lists)
	if err == nil && c.Kind != policy.MDMPerson {
		err = errMDMInvalid
	}
	if err != nil {
		// Of another organisation, another computer, or changed: the
		// rules of the administrator alone.
		log.Printf("policy: copy of the rules of the MDM for %s refused: %v", person, err)
		return false, nil
	}
	d := &mdmDoc{raw: bytes.Clone(raw), checked: c}
	if kept := s.mdm.people[c.Person]; c.For == s.mdm.anchor.Computer && kept != nil && kept.checked.Revision >= c.Revision {
		// Never older than what this computer applies to that person.
		d = kept
	}
	if kept := s.mdm.copies[person]; kept != nil && bytes.Equal(kept.raw, d.raw) {
		return true, nil
	}
	next := s.mdm.clone()
	next.copies[person] = d
	if len(next.people)+len(next.copies) > maxPeople {
		return false, errors.New("MDM: too many people")
	}
	if err := policy.ResolvePolicy(s.people[person], next.personLayer(person)).Validate(); err != nil {
		return false, err
	}
	undoOwn, err := s.recordOwnChoices(next)
	if err != nil {
		return false, err
	}
	committed, err := s.publishMDM(next)
	if !committed {
		undoOwn()
		return false, err
	}
	s.mdm = next
	clear(s.revisions)
	return true, err
}

// readCopy checks raw, a document of the MDM given for a copy, for this
// computer or another (policy.ReadCopiedMDM): under a CA anchor names, not
// revoked by lists; or, for this computer alone, as a document kept
// (policy.ReadKeptMDM), under a CA it retired that a document kept still
// needs, whose lists went with it: one signed for another computer under
// a CA retired is refused, its revocation unknown here.
func readCopy(raw []byte, anchor policy.MDMAnchor, lists *orgca.Lists) (policy.CheckedMDM, error) {
	c, err := policy.ReadCopiedMDM(raw, anchor, orgca.At{Lists: lists})
	if err == nil || len(anchor.Retired) == 0 {
		return c, err
	}
	if c, again := policy.ReadMDM(raw, policy.MDMAnchor{Authorities: anchor.Retired, Computer: anchor.Computer}, orgca.Kept); again == nil {
		return c, nil
	}
	return policy.CheckedMDM{}, err
}

// dropCopy removes the copy person holds, removed from this computer; the
// caller holds s.mu.
func (s *Store) dropCopy(person string) error {
	if s.mdm == nil || s.mdm.copies[person] == nil {
		return nil
	}
	next := s.mdm.clone()
	delete(next.copies, person)
	committed, err := s.publishMDM(next)
	if !committed {
		return err
	}
	s.mdm = next
	clear(s.revisions)
	return err
}
