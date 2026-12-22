package policystore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/policy"
)

// The locks of the MDM (ARCHITECTURE.md 8.2, « Qui verrouille »): its last
// signed documents, kept apart from the documents of the local
// administrator, as they came, under mdm/ (anchor.json, organization.json,
// computer.json, people/<person>.json), with the revocation lists of the
// CAs of the organization (ARCHITECTURE.md 6.0, « Autorités »), one per CA,
// the most recent, under revocation/<key of the CA>.crl. Each document is
// checked again at each start against the anchor kept with them, by its
// chain alone, its dates and revocation checked when it came; the value in
// force is computed by contracts/policy (Resolve…), here alone, and every
// local write is checked by it (Localize…).

const (
	mdmDir        = "mdm"
	mdmAnchorFile = "anchor.json"
	revocationDir = "revocation"
	revocationExt = ".crl"
)

var (
	errOtherMDM   = errors.New("Cet ordinateur dépend déjà d’un autre MDM.")
	errMDMOlder   = errors.New("document du MDM refusé : pas plus récent que celui appliqué")
	errMDMTwice   = errors.New("document du MDM refusé : donné deux fois")
	errMDMInvalid = errors.New("documents du MDM invalides")
)

// mdmDoc is a document of the MDM checked, with its bytes as signed.
type mdmDoc struct {
	raw     []byte
	checked policy.CheckedMDM
}

// mdmState is what the MDM gives this computer; nil without an MDM.
type mdmState struct {
	anchor       policy.MDMAnchor
	organization *mdmDoc
	computer     *mdmDoc
	people       map[string]*mdmDoc
	// lists are the revocation lists kept; nil, none yet or not read (the
	// documents of the system alone, loadSystemMDM).
	lists *orgca.Lists
}

func (m *mdmState) personLayer(person string) *policy.MDMLayer[policy.Policy] {
	if m == nil || m.people[person] == nil {
		return nil
	}
	c := m.people[person].checked
	return &policy.MDMLayer[policy.Policy]{Document: c.Policy, Locks: c.Locks}
}

func (m *mdmState) computerLayer() *policy.MDMLayer[policy.Computer] {
	if m == nil || m.computer == nil {
		return nil
	}
	c := m.computer.checked
	return &policy.MDMLayer[policy.Computer]{Document: c.Computer, Locks: c.Locks}
}

func (m *mdmState) organizationDoc() *policy.Organization {
	if m == nil || m.organization == nil {
		return nil
	}
	return &m.organization.checked.Organization
}

// doc is the document of kind for person kept, nil without.
func (m *mdmState) doc(kind, person string) *mdmDoc {
	switch kind {
	case policy.MDMOrganization:
		return m.organization
	case policy.MDMComputer:
		return m.computer
	}
	return m.people[person]
}

func (m *mdmState) set(d *mdmDoc) {
	switch d.checked.Kind {
	case policy.MDMOrganization:
		m.organization = d
	case policy.MDMComputer:
		m.computer = d
	default:
		m.people[d.checked.Person] = d
	}
}

func (s *Store) mdmPath(kind, person string) string {
	switch kind {
	case policy.MDMOrganization:
		return filepath.Join(s.dir, mdmDir, organizationFile)
	case policy.MDMComputer:
		return filepath.Join(s.dir, mdmDir, computerFile)
	}
	return filepath.Join(s.dir, mdmDir, peopleDir, person+".json")
}

// loadMDM reads and checks again the documents of the MDM kept. Without
// its anchor, nothing may be there. One that does not check refuses the
// start: going on without it would lift what it locks, and it was
// written only once checked.
func (s *Store) loadMDM() error       { return s.readMDM(false) }
func (s *Store) loadSystemMDM() error { return s.readMDM(true) }

func (s *Store) readMDM(systemOnly bool) error {
	dir := filepath.Join(s.dir, mdmDir)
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
	anchorData, err := readPrivate(filepath.Join(dir, mdmAnchorFile), policy.MaxSize)
	if err != nil {
		return fmt.Errorf("MDM: %w", err)
	}
	if anchorData == nil {
		return errMDMInvalid
	}
	anchor, err := policy.ParseMDMAnchor(anchorData)
	if err != nil {
		return fmt.Errorf("MDM: %w", err)
	}
	m := &mdmState{anchor: anchor, people: map[string]*mdmDoc{}}
	load := func(kind, person string) error {
		raw, err := readPrivate(s.mdmPath(kind, person), policy.MaxMDMDocument)
		if err != nil || raw == nil {
			return err
		}
		c, err := policy.ReadMDM(raw, anchor, orgca.Kept)
		if err != nil {
			return err
		}
		if c.Kind != kind || c.Person != person {
			return errMDMInvalid
		}
		m.set(&mdmDoc{raw: raw, checked: c})
		return nil
	}
	if err := load(policy.MDMOrganization, ""); err != nil {
		return fmt.Errorf("MDM, organisation : %w", err)
	}
	if err := load(policy.MDMComputer, ""); err != nil {
		return fmt.Errorf("MDM, ordinateur : %w", err)
	}
	if systemOnly {
		return s.checkInventory(m, true)
	}
	people := filepath.Join(dir, peopleDir)
	if info, err := os.Lstat(people); err != nil || !info.IsDir() {
		return errMDMInvalid
	}
	entries, err := os.ReadDir(people)
	if err != nil {
		return err
	}
	if len(entries) > maxPeople {
		return errors.New("MDM: too many people")
	}
	for _, e := range entries {
		// Written by the agent alone: anything else there is refused, as a
		// document that does not check.
		person, ok := strings.CutSuffix(e.Name(), ".json")
		if strings.HasPrefix(e.Name(), ".policy-") && e.Type().IsRegular() {
			// A write cut before its rename: not a document.
			continue
		}
		if !ok || !validPerson(person) || !e.Type().IsRegular() {
			return fmt.Errorf("MDM, personnes : %q inattendu", e.Name())
		}
		if err := load(policy.MDMPerson, person); err != nil {
			return fmt.Errorf("MDM, personne %s : %w", person, err)
		}
	}
	if m.lists, err = s.readLists(anchor); err != nil {
		return fmt.Errorf("MDM, listes de révocation : %w", err)
	}
	return s.checkInventory(m, false)
}

// readLists reads the revocation lists kept, each of a CA of anchor, under
// the name of its key: written only once checked, anything else there
// refuses the start, as a document that does not check.
func (s *Store) readLists(anchor policy.MDMAnchor) (*orgca.Lists, error) {
	dir := filepath.Join(s.dir, mdmDir, revocationDir)
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return orgca.ReadLists(anchor.Authorities, nil)
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errMDMInvalid
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(entries) > orgca.MaxAuthorities {
		return nil, errMDMInvalid
	}
	names := map[string]bool{}
	var raws [][]byte
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), revocationExt)
		if !ok || !e.Type().IsRegular() {
			return nil, fmt.Errorf("%q inattendu", e.Name())
		}
		raw, err := readPrivate(filepath.Join(dir, e.Name()), orgca.MaxRevocationList)
		if err != nil || raw == nil {
			return nil, errors.Join(errMDMInvalid, err)
		}
		names[id] = true
		raws = append(raws, raw)
	}
	lists, err := orgca.ReadLists(anchor.Authorities, raws)
	if err != nil {
		return nil, err
	}
	// Each under the name of its CA: one moved is refused.
	for id := range lists.Raw() {
		if !names[id] {
			return nil, errMDMInvalid
		}
	}
	return lists, nil
}

// readPrivate reads path, a regular file, without following a link, at
// most max bytes; nil without error when it does not exist.
func readPrivate(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errMDMInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errMDMInvalid
	}
	return data, nil
}

// InstallMDM installs documents of the MDM, signed, for the MDM of anchor,
// with lists, the revocation lists that came with them, at now, the clock
// of the computer (or, for an enrollment, the time its response was
// accepted): at its first installation, which ties this computer to it,
// and at each synchronisation; the internal API of the MDM client (and of
// the tests). A list more recent than the one kept for its CA takes its
// place, never an older one; one of another CA is left out. Every document
// is checked before anything is written: its certificate, up to a CA of
// anchor, valid at now and not revoked by the lists, its signature,
// computer, schema, a revision higher than the one applied (the same bytes
// again change nothing), its files kept, the documents in force valid; one
// refused refuses them all, the last valid staying applied. A document
// kept whose key the lists revoke since no longer holds back another by
// its revision: a stolen key may have signed it with the highest. It
// reports whether something changed.
func (s *Store) InstallMDM(anchor policy.MDMAnchor, raws, lists [][]byte, now time.Time) (bool, error) {
	if err := anchor.Validate(); err != nil {
		return false, err
	}
	if now.IsZero() {
		return false, errMDMInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mdm != nil && !s.mdm.anchor.Same(anchor) {
		return false, errOtherMDM
	}
	anchor.Authorities = slices.Clone(anchor.Authorities)
	next := &mdmState{anchor: anchor, people: map[string]*mdmDoc{}}
	if s.mdm != nil {
		*next = *s.mdm
		next.people = make(map[string]*mdmDoc, len(s.mdm.people))
		for k, v := range s.mdm.people {
			next.people[k] = v
		}
	}
	merged, listsChanged, err := next.lists.Merge(anchor.Authorities, lists)
	if err != nil {
		return false, fmt.Errorf("liste de révocation refusée : %w", err)
	}
	next.lists = merged
	at := orgca.At{Now: now, Lists: merged}
	var fresh []*mdmDoc
	seen := map[string]bool{}
	for _, raw := range raws {
		c, err := policy.ReadMDM(raw, anchor, at)
		if err != nil {
			return false, err
		}
		id := c.Kind + "/" + c.Person
		if seen[id] {
			return false, errMDMTwice
		}
		seen[id] = true
		if kept := next.doc(c.Kind, c.Person); kept != nil {
			if bytes.Equal(kept.raw, raw) {
				continue
			}
			if c.Revision <= kept.checked.Revision && !merged.Revokes(anchor.Authorities, kept.checked.Certificate) {
				return false, errMDMOlder
			}
		}
		d := &mdmDoc{raw: bytes.Clone(raw), checked: c}
		next.set(d)
		fresh = append(fresh, d)
	}
	if len(next.people) > maxPeople {
		return false, errors.New("MDM: too many people")
	}
	if err := s.missingFiles(policy.ResolveOrganization(s.organization, next.organizationDoc(), true).Files()); err != nil {
		return false, err
	}
	// What would be in force must hold: the MDM's with the administrator's.
	if err := policy.ResolveComputer(s.computer, next.computerLayer()).Validate(); err != nil {
		return false, err
	}
	if err := policy.ResolveOrganization(s.organization, next.organizationDoc(), true).Validate(); err != nil {
		return false, err
	}
	for _, d := range fresh {
		if d.checked.Kind == policy.MDMPerson {
			if err := policy.ResolvePolicy(s.people[d.checked.Person], next.personLayer(d.checked.Person)).Validate(); err != nil {
				return false, err
			}
		}
	}
	if s.mdm != nil && len(fresh) == 0 && !listsChanged {
		return false, nil
	}
	// A clearing left halfway completes first: next may relax a setting
	// whose former value of the administrator would come back.
	if err := s.clearLockedForAll(s.mdm); err != nil {
		return false, err
	}
	adminBefore := s.computerNow().AdminDurationMinutes()
	committed, err := s.publishMDM(next)
	if !committed {
		return false, err
	}
	s.mdm = next
	clear(s.revisions)
	// Done again at the next start or installation when cut or failed.
	if clearErr := s.clearLockedForAll(next); clearErr != nil {
		log.Printf("policy: clearing what the MDM locks for everyone: %v", clearErr)
	}
	if after := s.computerNow().AdminDurationMinutes(); s.adminMinutes != nil && after != adminBefore {
		s.adminMinutes(after)
	}
	s.pruneFiles()
	return true, err
}

// clearLockedForAll removes from the documents of the local administrator
// what they fixed or lifted of the settings m locks for everyone
// (ARCHITECTURE.md 8.2, « Qui verrouille »), file by file, each written
// whole, the memory following each file written: relaxed later, such a
// setting starts again from what the MDM gives. It changes nothing in
// force, the MDM's value holding these settings; done again at each start
// and before each installation, it completes a clearing a cut or a failed
// write left halfway. It logs each setting cleared, never its value. The
// caller holds s.mu.
func (s *Store) clearLockedForAll(m *mdmState) error {
	if m == nil {
		return nil
	}
	var errs []error
	if layer := m.computerLayer(); layer != nil {
		if c, cleared := policy.WithoutLockedForAll(s.computer, layer.Locks); cleared != nil {
			if err := write(filepath.Join(s.dir, computerFile), c, reflect.DeepEqual(c, policy.Computer{})); err != nil {
				errs = append(errs, err)
			} else {
				s.computer = c
				log.Printf("policy: locked for everyone by the MDM, cleared from the configuration of the computer: %v", cleared)
			}
		}
	}
	for _, person := range slices.Sorted(maps.Keys(s.people)) {
		layer := m.personLayer(person)
		if layer == nil {
			continue
		}
		p, cleared := policy.WithoutLockedForAll(s.people[person], layer.Locks)
		if cleared == nil {
			continue
		}
		empty := reflect.DeepEqual(p, policy.Policy{})
		if err := write(filepath.Join(s.dir, peopleDir, person+".json"), p, empty); err != nil {
			errs = append(errs, err)
			continue
		}
		if empty {
			delete(s.people, person)
		} else {
			s.people[person] = p
		}
		log.Printf("policy: locked for everyone by the MDM, cleared from the policy of %s: %v", person, cleared)
	}
	return errors.Join(errs...)
}

func marshalAnchor(a policy.MDMAnchor) ([]byte, error) {
	data, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	if _, err := policy.ParseMDMAnchor(data); err != nil {
		return nil, err
	}
	return data, nil
}

// Managed tells whether an MDM manages this computer.
func (s *Store) Managed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mdm != nil
}

// personNow is the policy in force of person, with its locks shown; the
// caller holds s.mu.
func (s *Store) personNow(person string) policy.Policy {
	return policy.ResolvePolicy(s.people[person], s.mdm.personLayer(person))
}

// computerNow is the configuration of the computer in force, with its
// locks shown; the caller holds s.mu.
func (s *Store) computerNow() policy.Computer {
	return policy.ResolveComputer(s.computer, s.mdm.computerLayer())
}

// organizationNow is the configuration of the organisation in force, with
// its locks shown; the caller holds s.mu.
func (s *Store) organizationNow() policy.Organization {
	return policy.ResolveOrganization(s.organization, s.mdm.organizationDoc(), s.mdm != nil)
}

// ShownPolicy, ShownComputer and ShownOrganization are the documents in
// force as the interface reads them, Locked saying what the MDM holds.
func (s *Store) ShownPolicy(person string) policy.Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.personNow(person)
}

func (s *Store) ShownComputer() policy.Computer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.computerNow()
}

func (s *Store) ShownOrganization() policy.Organization {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.organizationNow()
}

// SetBy is who set the setting key of the policy of person, which the
// person cannot change: « par votre organisation » for a lock of the MDM,
// « par l’administrateur » otherwise.
func (s *Store) SetBy(person, key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return policy.SetBy(s.personNow(person).Locked, key)
}

// ComputerSetBy is SetBy for a setting of the configuration of the
// computer.
func (s *Store) ComputerSetBy(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return policy.SetBy(s.computerNow().Locked, key)
}

// ImportedComputer is the configuration of the computer that an import of
// c would put in force, nothing written: what the MDM locks stays
// (ARCHITECTURE.md 8.6); without an MDM, c replaces the choices of the
// administrator.
func (s *Store) ImportedComputer(c policy.Computer) (policy.Computer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, err := policy.LocalizeComputer(s.computer, c, s.mdm.computerLayer(), policy.Import)
	if err != nil {
		return policy.Computer{}, err
	}
	out := policy.ResolveComputer(next, s.mdm.computerLayer())
	out.Locked = nil
	return out, out.Validate()
}

// unchanged tells two documents of the same type equal but for Locked,
// which osixia-atoll-agent recomputes.
func unchanged[T any](a, b T) bool {
	clearLocked(&a)
	clearLocked(&b)
	return reflect.DeepEqual(a, b)
}

func clearLocked(doc any) {
	if f := reflect.ValueOf(doc).Elem().FieldByName("Locked"); f.IsValid() {
		f.Set(reflect.Zero(f.Type()))
	}
}

// WithCatalogTokens keeps the effective catalog list and its token lock
// stable until the local write completes. An import skips locked values.
func (s *Store) WithCatalogTokens(person string, mode policy.WriteMode, write func(policy.Policy) error) error {
	if !validPerson(person) {
		return errors.New("Personne inconnue.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.personNow(person)
	lock := p.Locked[policy.CatalogTokensLock]
	if mode == policy.Import && lock != "" {
		return nil
	}
	if lock == policy.LockAll {
		return policy.ErrLockedByOrganization
	}
	return write(p)
}
