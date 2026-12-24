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
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

// The locks of the MDM (ARCHITECTURE.md 8.2, « Qui verrouille »): its last
// signed documents, kept apart from the documents of the local
// administrator, as they came, under mdm/ (anchor.json, organization.json,
// computer.json, people/<person>.json), with the revocation lists of the
// CAs of the organization (ARCHITECTURE.md 6.0, « Autorités »), one per CA,
// the most recent, under revocation/<key of the CA>.crl, and the last
// organization file that came with them, which names the CAs of the anchor
// (osixia-atoll.atollorg; ReceiveMDM). Each document is
// checked again at each start against the anchor kept with them, by its
// chain alone, its dates and revocation checked when it came; the value in
// force is computed by contracts/policy (Resolve…), here alone, and every
// local write is checked by it (Localize…).

const (
	mdmDir        = "mdm"
	mdmAnchorFile = "anchor.json"
	mdmOrgFile    = orgfile.Name
	revocationDir = "revocation"
	revocationExt = ".crl"
)

var (
	errOtherMDM = errors.New("Cet ordinateur dépend déjà d’un autre MDM.")
	// ErrMDMOlder refuses a document not newer than the one kept.
	ErrMDMOlder   = errors.New("document du MDM refusé : pas plus récent que celui appliqué")
	errMDMTwice   = fmt.Errorf("%w : donné deux fois", ErrMDMInvalid)
	errMDMInvalid = ErrMDMInvalid
	// ErrMDMInvalid refuses what does not read, or is not for this computer.
	ErrMDMInvalid = errors.New("documents du MDM invalides")
	// ErrMDMConflict refuses documents valid alone, not with the settings
	// made on this computer.
	ErrMDMConflict = errors.New("documents du MDM refusés : incompatibles avec les réglages de cet ordinateur")
	// ErrMDMFull refuses more people than a computer keeps.
	ErrMDMFull = errors.New("documents du MDM refusés : trop de personnes")
	// ErrMDMFile tells that the organization file is what was refused, not
	// the documents that came with it.
	ErrMDMFile = errors.New("fichier d’organisation du MDM refusé")
	// ErrNotManaged refuses documents of the MDM received for a computer it
	// does not manage yet: its enrollment ties it first (InstallMDM).
	ErrNotManaged = errors.New("Cet ordinateur ne dépend d’aucun MDM.")
	// ErrMDMLeft refuses an organization file without an MDM on a computer
	// one manages: leaving it takes a new installation (ARCHITECTURE.md 6.0).
	ErrMDMLeft = errors.New("Ce fichier d’organisation ne nomme pas de MDM : il faut réinstaller Atoll pour quitter celui de cet ordinateur.")
)

// mdmDoc is a document of the MDM checked, with its bytes as signed.
type mdmDoc struct {
	raw     []byte
	checked policy.CheckedMDM
}

// mdmState is what the MDM gives this computer; nil without an MDM.
type mdmState struct {
	anchor policy.MDMAnchor
	// file is the last organization file that came with the documents,
	// which names the CAs of anchor; nil, none since the enrollment.
	file         *orgfile.File
	fileRaw      []byte
	organization *mdmDoc
	computer     *mdmDoc
	people       map[string]*mdmDoc
	// copies are the documents of the MDM a person added here holds, by
	// her identifier, copied from another person (mdm_copy.go): the
	// document of that person, as signed, until the MDM gives her own.
	copies map[string]*mdmDoc
	// lists are the revocation lists kept; nil, none yet or not read (the
	// documents of the system alone, loadSystemMDM).
	lists *orgca.Lists
}

func (m *mdmState) personLayer(person string) *policy.MDMLayer[policy.Policy] {
	d := m.personDoc(person)
	if d == nil {
		return nil
	}
	c := d.checked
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
		// Her own document takes the place of a copy she held, in the
		// same set published.
		m.people[d.checked.Person] = d
		delete(m.copies, d.checked.Person)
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
	m := &mdmState{anchor: anchor, people: map[string]*mdmDoc{}, copies: map[string]*mdmDoc{}}
	load := func(kind, person string) error {
		raw, err := readPrivate(s.mdmPath(kind, person), policy.MaxMDMDocument)
		if err != nil || raw == nil {
			return err
		}
		c, err := policy.ReadKeptMDM(raw, anchor)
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
	if err := m.loadFile(filepath.Join(dir, mdmOrgFile)); err != nil {
		return fmt.Errorf("MDM, fichier d’organisation : %w", err)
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
	if err := s.readCopies(m); err != nil {
		return fmt.Errorf("MDM, copies : %w", err)
	}
	if m.lists, err = s.readLists(anchor); err != nil {
		return fmt.Errorf("MDM, listes de révocation : %w", err)
	}
	return s.checkInventory(m, false)
}

// loadFile reads the organization file kept with the documents, if any:
// checked again by its chain alone, its dates and revocation checked when
// it came, it names the CAs of the anchor.
func (m *mdmState) loadFile(path string) error {
	raw, err := readPrivate(path, orgfile.Max)
	if err != nil || raw == nil {
		return err
	}
	f, err := orgfile.Read(raw, time.Time{})
	if err != nil {
		return err
	}
	if f.Mdm == nil || !slices.EqualFunc(f.Authorities, m.anchor.Authorities, bytes.Equal) {
		return errMDMInvalid
	}
	m.file, m.fileRaw = f, raw
	return nil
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
	next := &mdmState{anchor: anchor, people: map[string]*mdmDoc{}, copies: map[string]*mdmDoc{}}
	if s.mdm != nil {
		next = s.mdm.clone()
	}
	return s.installMDM(next, false, raws, lists, now)
}

func (m *mdmState) clone() *mdmState {
	next := *m
	next.anchor.Authorities = slices.Clone(m.anchor.Authorities)
	next.anchor.Retired = slices.Clone(m.anchor.Retired)
	next.people = make(map[string]*mdmDoc, len(m.people))
	for k, v := range m.people {
		next.people[k] = v
	}
	next.copies = maps.Clone(m.copies)
	if next.copies == nil {
		next.copies = map[string]*mdmDoc{}
	}
	return &next
}

// MDMReceived is what came from the MDM of this computer at a
// synchronisation (ReceiveMDM): its signed documents, the revocation lists
// of the CAs of the organization, and, when it changed, its organization
// file, by the same way.
type MDMReceived struct {
	// File is the organization file, nil without. Kept is the one the
	// computer kept outside of the store (installmedia.OrganizationDataDir),
	// the one its enrollment began with, nil without: no file comes older
	// than it, by its date of signature, while the store keeps none.
	File, Kept []byte
	Documents  [][]byte
	Lists      [][]byte
	// Now is the clock of the computer.
	Now time.Time
}

// MDMFileChange tells what a new organization file changed, nothing if
// none came or the same again.
type MDMFileChange struct {
	// Replaced: a new file is kept.
	Replaced bool
	// Authorities: the CAs it names are not those of the former.
	Authorities bool
	// Origin: the address of the MDM changed; the MDM client follows the
	// file kept (MDMFile).
	Origin bool
}

// ReceiveMDM installs what the MDM of this computer gives at a
// synchronisation, as InstallMDM, for the anchor kept, with, when one
// comes, a new organization file (ARCHITECTURE.md 6.0, « Autorités »): an
// enrolled computer takes it, without a new enrollment, only signed by a
// key that a CA it knows already certifies, valid at r.Now and not revoked
// by the lists kept, with those that came; never older, by its date of
// signature, than the file kept (the store's, otherwise r.Kept); naming an
// MDM still, leaving it taking a new installation. Its CAs become those of
// the anchor; the lists of the CAs it no longer names go; a document kept,
// signed under one of these, stays in force until another takes its place,
// which its revision then does not hold back (Retired). Documents that
// come with it are checked under its CAs: a CA changes in two files, the
// first signed under the former naming both, the second signed under the
// new naming it alone. Everything is checked before anything is written,
// then written in one go (publishMDM): a cut leaves the former set whole
// or the new one.
func (s *Store) ReceiveMDM(r MDMReceived) (bool, MDMFileChange, error) {
	if r.Now.IsZero() {
		return false, MDMFileChange{}, errMDMInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mdm == nil {
		return false, MDMFileChange{}, ErrNotManaged
	}
	next := s.mdm.clone()
	var change MDMFileChange
	if r.File != nil && !bytes.Equal(r.File, s.mdm.fileRaw) {
		f, err := orgfile.Accept(r.File, r.Now)
		if err != nil {
			return false, change, fileRefused(err)
		}
		// The file kept: the store's, otherwise the one the enrollment
		// began with.
		former := s.mdm.file
		if former == nil && r.Kept != nil {
			if former, err = orgfile.Read(r.Kept, time.Time{}); err != nil {
				return false, change, fileRefused(err)
			}
		}
		signed := int64(0)
		if former != nil {
			signed = former.SignedUnix
		}
		// The lists the computer keeps, with those that came, of the CAs
		// it knows now.
		known, _, err := s.mdm.lists.Merge(s.mdm.anchor.Authorities, r.Lists)
		if err != nil {
			return false, change, fmt.Errorf("liste de révocation refusée : %w", err)
		}
		if err := f.Follows(s.mdm.anchor.Authorities, signed, orgca.At{Now: r.Now, Lists: known}); err != nil {
			return false, change, fileRefused(err)
		}
		if f.Mdm == nil {
			return false, change, fileRefused(ErrMDMLeft)
		}
		change.Replaced = true
		change.Authorities = !slices.EqualFunc(f.Authorities, s.mdm.anchor.Authorities, bytes.Equal)
		change.Origin = former == nil || former.Mdm.GetOrigin() != f.Mdm.GetOrigin()
		next.anchor.Authorities = slices.Clone(f.Authorities)
		next.file, next.fileRaw = f, bytes.Clone(r.File)
	}
	changed, err := s.installMDM(next, change.Replaced, r.Documents, r.Lists, r.Now)
	if !changed {
		change = MDMFileChange{}
	}
	return changed, change, err
}

func fileRefused(err error) error { return fmt.Errorf("%w : %w", ErrMDMFile, err) }

// MDMFile is the organization file kept with the documents of the MDM,
// nil without: the last that came from it.
func (s *Store) MDMFile() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mdm == nil {
		return nil
	}
	return bytes.Clone(s.mdm.fileRaw)
}

// installMDM checks and publishes next, s.mdm with the documents raws and
// the lists that came, at now; anchorChanged, its CAs or file are new. The
// documents are checked under the CAs of next.anchor alone. The caller
// holds s.mu.
func (s *Store) installMDM(next *mdmState, anchorChanged bool, raws, lists [][]byte, now time.Time) (bool, error) {
	changed, err := s.checkMDM(next, anchorChanged, raws, lists, now)
	if err != nil || !changed {
		return false, err
	}
	// A clearing left halfway completes first: next may relax a setting
	// whose former value of the administrator would come back.
	if err := s.clearLockedForAll(s.mdm); err != nil {
		return false, err
	}
	// The own choices of the settings locked for everyone anew, to clear
	// at the next opening of each vault: kept before the publication, the
	// installation refused when they cannot be.
	undoOwn, err := s.recordOwnChoices(next)
	if err != nil {
		return false, err
	}
	// So for the islets it no longer imposes.
	undoPresence, err := s.presenceLiftedByMDM(next)
	if err != nil {
		undoOwn()
		return false, err
	}
	adminBefore := s.computerNow().AdminDurationMinutes()
	committed, err := s.publishMDM(next)
	if !committed {
		undoPresence()
		undoOwn()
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

// checkMDM checks next, s.mdm with the documents raws and the lists that
// came put into it, at now, as installMDM publishes it, nothing written: it
// reports whether something changes. The caller holds s.mu.
func (s *Store) checkMDM(next *mdmState, anchorChanged bool, raws, lists [][]byte, now time.Time) (bool, error) {
	anchor := next.anchor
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
			return false, fmt.Errorf("%w : %w", ErrMDMInvalid, err)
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
			// A document kept under a CA no longer named, or by a key
			// revoked since, no longer holds back another by its revision.
			if c.Revision <= kept.checked.Revision && orgca.Certifies(anchor.Authorities, kept.checked.Certificate) &&
				!merged.Revokes(anchor.Authorities, kept.checked.Certificate) {
				return false, ErrMDMOlder
			}
		}
		if s.belowFloor(c, anchor, merged) {
			return false, ErrMDMOlder
		}
		d := &mdmDoc{raw: bytes.Clone(raw), checked: c}
		next.set(d)
		fresh = append(fresh, d)
	}
	if len(next.people)+len(next.copies) > maxPeople {
		return false, ErrMDMFull
	}
	// The CAs retired still in use: those of the documents kept, until
	// another takes their place.
	if s.mdm != nil {
		if next.anchor.Retired, err = next.retired(s.mdm); err != nil {
			return false, err
		}
		anchorChanged = anchorChanged || !slices.EqualFunc(next.anchor.Retired, s.mdm.anchor.Retired, bytes.Equal)
	}
	// No new document changes nothing in force: a revocation is never held
	// back by a file missing nor by a setting made here.
	if s.mdm == nil || len(fresh) != 0 {
		if err := s.checkInForce(next, fresh); err != nil {
			return false, err
		}
	}
	return s.mdm == nil || len(fresh) != 0 || listsChanged || anchorChanged, nil
}

// checkInForce checks what next would put in force, the documents of the
// MDM with those of the administrator, fresh being the new ones: it must
// hold, its files kept. The caller holds s.mu.
func (s *Store) checkInForce(next *mdmState, fresh []*mdmDoc) error {
	organization := policy.ResolveOrganization(s.organization, next.organizationDoc(), true)
	if err := s.missingFiles(organization.Files()); err != nil {
		return err
	}
	checks := []error{policy.ResolveComputer(s.computer, next.computerLayer()).Validate(), organization.Validate()}
	for _, d := range fresh {
		if person := d.checked.Person; d.checked.Kind == policy.MDMPerson {
			checks = append(checks, policy.ResolvePolicy(s.people[person], next.personLayer(person)).Validate())
		}
	}
	if err := errors.Join(checks...); err != nil {
		return fmt.Errorf("%w : %w", ErrMDMConflict, err)
	}
	return nil
}

// CheckMDM checks documents of the MDM of this computer as InstallMDM
// installs them at now, with lists, those that came with them, beside those
// kept, and writes nothing: for a person the MDM adds, whose policy is
// installed only once everything of her was checked, and for a folder read
// before it is applied.
func (s *Store) CheckMDM(raws, lists [][]byte, now time.Time) error {
	if now.IsZero() {
		return errMDMInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mdm == nil {
		return ErrNotManaged
	}
	_, err := s.checkMDM(s.mdm.clone(), false, raws, lists, now)
	return err
}

// MDMTrust is what a document that comes from the MDM of this computer is
// checked by: its anchor, and the revocation lists kept; false without an
// MDM.
func (s *Store) MDMTrust() (policy.MDMAnchor, *orgca.Lists, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mdm == nil {
		return policy.MDMAnchor{}, nil, false
	}
	// A set kept never changes, another takes its place; its anchor and
	// lists are only read.
	return s.mdm.clone().anchor, s.mdm.lists, true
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

// retired are the CAs of former, named or retired, that m no longer names
// but that certify still a document m keeps: kept for it to be read again
// at each start, until another takes its place.
func (m *mdmState) retired(former *mdmState) ([][]byte, error) {
	var kept [][]byte
	docs := append([]*mdmDoc{m.organization, m.computer}, slices.Collect(maps.Values(m.people))...)
	for _, d := range append(docs, slices.Collect(maps.Values(m.copies))...) {
		if d != nil {
			kept = append(kept, d.checked.Certificate)
		}
	}
	var out [][]byte
	for _, ca := range append(slices.Clone(former.anchor.Authorities), former.anchor.Retired...) {
		named := slices.ContainsFunc(m.anchor.Authorities, func(c []byte) bool { return bytes.Equal(c, ca) })
		if named || slices.ContainsFunc(out, func(c []byte) bool { return bytes.Equal(c, ca) }) {
			continue
		}
		if slices.ContainsFunc(kept, func(leaf []byte) bool { return orgca.Certifies([][]byte{ca}, leaf) }) {
			out = append(out, ca)
		}
	}
	if len(out) > orgca.MaxAuthorities {
		return nil, errors.New("documents du MDM refusés : trop d’autorités retirées encore en usage")
	}
	return out, nil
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
