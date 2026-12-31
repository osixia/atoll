// Package policystore keeps the policy of each person and the
// configuration of the computer (ARCHITECTURE.md 8.3), each setting in one
// of them alone. osixia-atoll-agent alone writes them, in a directory of root alone outside
// `root` (on our ISO, the updates alone write `root`, ARCHITECTURE.md
// 13.3), never in the vault of the person, who would write it again; they
// are read before the vault opens, once the person is chosen. The interface
// only asks for a change, which osixia-atoll-agent checks.
package policystore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/policy"
)

const (
	peopleDir        = "people"
	computerFile     = "computer.json"
	organizationFile = "organization.json"
	// maxPeople bounds the policies of people read at the start.
	maxPeople = 1024
)

// Store keeps the policies; every file was read and checked at Open, and
// is written only whole, after its checks.
type Store struct {
	mu  sync.Mutex
	dir string
	// people are the policies, by person; computer and organization the
	// configurations of the computer and of its organisation.
	people       map[string]policy.Policy
	computer     policy.Computer
	organization policy.Organization
	adminMinutes func(int)
	// everyone names the people of the computer (OnEveryone).
	everyone func() []string
	// presence records the islets a policy no longer imposes (presence.go).
	presence func(PresenceChange) (undo func(), err error)
	// revisions keeps the revision of each person, computed once after
	// each change rather than at each response.
	revisions map[string]string
	// upload is the file being added (files.go), lastFile the last one
	// kept, checked the files whose print was checked.
	upload   *upload
	lastFile string
	pins     map[string]int
	checked  map[string]bool
	// mdm is what the MDM gives, nil without (mdm.go).
	mdm *mdmState
	// own are, by person, the settings whose own choices are to clear at
	// the next opening of their vault (own_choices.go).
	own map[string][]string
	// floors are the revisions a return to a version before could not keep
	// (restore.go).
	floors map[string]floor
	// anchor keeps what the documents reached (anchor.go); nil without.
	anchor Anchor
}

// Open reads the policies of dir, created for root alone if missing. A file
// that does not read strictly refuses the start: going on without it would
// loosen what it imposes.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, peopleDir), 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, people: map[string]policy.Policy{}, revisions: map[string]string{}, checked: map[string]bool{}}
	entries, err := os.ReadDir(filepath.Join(dir, peopleDir))
	if err != nil {
		return nil, err
	}
	if len(entries) > maxPeople {
		return nil, errors.New("policies of people: too many")
	}
	for _, e := range entries {
		person, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !validPerson(person) || !e.Type().IsRegular() {
			// Written by the agent only after its write; a left-over
			// temporary file or anything else is not a policy.
			continue
		}
		p, err := loadPerson(filepath.Join(dir, peopleDir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("policy of person %s: %w", person, err)
		}
		s.people[person] = p
	}
	if s.computer, err = loadComputer(filepath.Join(dir, computerFile)); err != nil {
		return nil, fmt.Errorf("configuration of the computer: %w", err)
	}
	if s.organization, err = loadOrganization(filepath.Join(dir, organizationFile)); err != nil {
		return nil, fmt.Errorf("configuration of the organisation: %w", err)
	}
	if err := s.loadMDM(); err != nil {
		return nil, err
	}
	s.removeCutMDM()
	if s.own, err = loadOwnChoices(filepath.Join(dir, ownChoicesFile)); err != nil {
		return nil, fmt.Errorf("own choices to clear: %w", err)
	}
	if s.floors, err = s.loadFloors(); err != nil {
		return nil, fmt.Errorf("revisions of the MDM: %w", err)
	}
	// Completes a clearing cut after the installation of the MDM's
	// documents: inert until then, the MDM's value holding.
	if err := s.clearLockedForAll(s.mdm); err != nil {
		log.Printf("policy: clearing what the MDM locks for everyone: %v", err)
	}
	return s, nil
}

// leftPolicy are the settings a policy of a person no longer gives. Most
// went to the configurations of the computer and of its organisation
// (ARCHITECTURE.md 8.1): read
// from a policy written before, they are left out, said, rather than refuse
// the start; the administrator gives them again to the computer. The
// catalogs added and removed went to the space of the person
// (ARCHITECTURE.md 12.9): to add, or remove, again. The islet by
// default is no more. The four lists of devices became one, deviceRules
// (ARCHITECTURE.md 10.4), those of the islets too (leftIslet): to set again.
var leftPolicy = append([]string{"publicName", "isolation", "updateDownloadDeferral", "updateInstallDeferral", "updateMaxAge", "organization", "revokedKeys", "background", "catalogs", "catalogsRemoved", "defaultIslet"}, leftIslet...)

var leftIslet = []string{"usbKindsOff", "bluetoothKindsOff", "allowedDevices", "deniedDevices"}

// loadPerson reads the policy of a person strictly, but for the settings
// that left it.
func loadPerson(path string) (policy.Policy, error) {
	p, err := policy.Load(path)
	if err == nil {
		return p, nil
	}
	data, readErr := os.ReadFile(path)
	var fields map[string]json.RawMessage
	if readErr != nil || len(data) > policy.MaxSize || json.Unmarshal(data, &fields) != nil {
		return policy.Policy{}, err
	}
	var dropped []string
	for _, key := range leftPolicy {
		if _, ok := fields[key]; ok {
			delete(fields, key)
			dropped = append(dropped, key)
		}
	}
	var islets map[string]map[string]json.RawMessage
	if raw, ok := fields["islets"]; ok && json.Unmarshal(raw, &islets) == nil {
		found := len(dropped)
		for name, islet := range islets {
			for _, key := range leftIslet {
				if _, ok := islet[key]; ok {
					delete(islet, key)
					dropped = append(dropped, "islets."+name+"."+key)
				}
			}
		}
		if len(dropped) > found {
			raw, marshalErr := json.Marshal(islets)
			if marshalErr != nil {
				return policy.Policy{}, err
			}
			fields["islets"] = raw
		}
	}
	if len(dropped) == 0 {
		return policy.Policy{}, err
	}
	data, marshalErr := json.Marshal(fields)
	if marshalErr != nil {
		return policy.Policy{}, err
	}
	p, err = policy.Parse(data)
	if err == nil {
		log.Printf("policy: %s: settings that left the policy left out: %v", filepath.Base(path), dropped)
	}
	return p, err
}

// computerKeys are the settings of the configuration of the computer, by
// the contract itself: one missing from a list kept by hand would be left
// out as unknown, with what it imposes.
var computerKeys = settingNames(reflect.TypeFor[policy.Computer]())

// settingNames gives the JSON names of the fields of a document.
func settingNames(t reflect.Type) []string {
	var names []string
	for f := range t.Fields() {
		if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); name != "" && name != "-" {
			names = append(names, name)
		}
	}
	return names
}

// loadComputer reads the configuration of the computer strictly; a file
// with settings this version does not know, a later one having written them,
// keeps all those it knows, the others left out, said, rather than refuse
// the start (ARCHITECTURE.md 13.3). One it knows but whose value it refuses
// is never left out: the file is refused.
func loadComputer(path string) (policy.Computer, error) {
	c, err := policy.LoadComputer(path)
	if err == nil {
		return c, nil
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		return policy.Computer{}, err
	}
	known, dropped := knownOfComputer(data)
	if len(dropped) == 0 {
		return policy.Computer{}, err
	}
	c, err = policy.ParseComputer(known)
	if err == nil {
		log.Printf("policy: %s: settings that are not of the computer left out: %q", filepath.Base(path), dropped)
	}
	return c, err
}

// knownOfComputer gives data, a configuration of the computer, without the
// settings this version does not know, and their names; none when it knows
// them all, or data does not read.
func knownOfComputer(data []byte) ([]byte, []string) {
	var fields map[string]json.RawMessage
	if len(data) > policy.MaxSize || json.Unmarshal(data, &fields) != nil {
		return nil, nil
	}
	var dropped []string
	for key := range fields {
		if !slices.Contains(computerKeys, key) {
			delete(fields, key)
			dropped = append(dropped, key)
		}
	}
	if len(dropped) == 0 {
		return nil, nil
	}
	known, err := json.Marshal(fields)
	if err != nil {
		return nil, nil
	}
	slices.Sort(dropped)
	return known, dropped
}

// LeftOutOfComputer names the settings loadComputer leaves out of data, the
// file of the configuration of the computer; none when it refuses it.
func LeftOutOfComputer(data []byte) []string {
	known, dropped := knownOfComputer(data)
	if len(dropped) == 0 {
		return nil
	}
	if _, err := policy.ParseComputer(known); err != nil {
		return nil
	}
	return dropped
}

// removedFromOrganization are the settings the configuration of the
// organisation no longer has: read from a file written before, they are
// left out, said, rather than refuse the start. Given again, from an
// import or by the MDM, they are refused.
var removedFromOrganization = []string{"restrictedDistribution"}

// loadOrganization reads the configuration of the organisation strictly,
// but for the settings it no longer has.
func loadOrganization(path string) (policy.Organization, error) {
	o, err := policy.LoadOrganization(path)
	if err == nil {
		return o, nil
	}
	data, readErr := os.ReadFile(path)
	var fields map[string]json.RawMessage
	if readErr != nil || len(data) > policy.MaxSize || json.Unmarshal(data, &fields) != nil {
		return policy.Organization{}, err
	}
	var dropped []string
	for _, key := range removedFromOrganization {
		if _, ok := fields[key]; ok {
			delete(fields, key)
			dropped = append(dropped, key)
		}
	}
	if len(dropped) == 0 {
		return policy.Organization{}, err
	}
	data, marshalErr := json.Marshal(fields)
	if marshalErr != nil {
		return policy.Organization{}, err
	}
	o, err = policy.ParseOrganization(data)
	if err == nil {
		log.Printf("policy: %s: settings the organisation no longer has left out: %v", filepath.Base(path), dropped)
	}
	return o, err
}

// validPerson: an identifier of osixia-atoll-agent (persons.go), lowercase letters
// and figures, 1 to 32: a name of file, longer than policy.MaxPersonID for a
// document kept since before that bound, which nothing received passes.
func validPerson(person string) bool {
	if len(person) == 0 || len(person) > 32 {
		return false
	}
	for _, r := range person {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// Effective is the policy that applies to person: theirs, the only one,
// with what the MDM gives and locks (mdm.go), Locked saying it for the
// refusals to say who set what they refuse (policy.SetBy).
func (s *Store) Effective(person string) policy.Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.personNow(person)
}

// Get is the policy of person, refused for an identifier not valid.
func (s *Store) Get(person string) (policy.Policy, error) {
	if !validPerson(person) {
		return policy.Policy{}, errors.New("Personne inconnue.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.personNow(person)
	p.Locked = nil
	return p, nil
}

// WithInitialImages supplies the images still promised by imported policies,
// including policies of people whose encrypted data is in quarantine. Keep
// the policy set stable while the caller decides which cached images to delete.
func (s *Store) WithInitialImages(use func(map[string]bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	images := map[string]bool{}
	people := maps.Clone(s.people)
	if s.mdm != nil {
		for person := range s.mdm.people {
			people[person] = policy.Policy{}
		}
		for person := range s.mdm.copies {
			people[person] = policy.Policy{}
		}
	}
	for person := range people {
		for _, rule := range s.personNow(person).Islets {
			if rule.InitialImage != "" {
				images[rule.InitialImage] = true
			}
		}
	}
	use(images)
}

// Set replaces the policy of person by p, already read strictly, the
// policy in force as read (Get) and changed; an empty one removes it. With
// an MDM, what it locks for everyone is refused, what it locks for the
// person lifted where p no longer imposes it (contracts/policy,
// LocalizePolicy). It reports whether the policy changed.
func (s *Store) Set(person string, p policy.Policy) (bool, error) {
	return s.setPerson(person, p, policy.Administer, false)
}

// SetConfirmed is Set, the administrator having confirmed that the islets
// p no longer imposes, or refuses, are erased, when it withdraws some (presence.go).
func (s *Store) SetConfirmed(person string, p policy.Policy) (bool, error) {
	return s.setPerson(person, p, policy.Administer, true)
}

// ImportPerson is Set for the policy of a person from a folder: what the
// MDM locks stays, never refused (ARCHITECTURE.md 8.6), as ImportComputer;
// what p lifts of the files of the islets is left out, the administrator
// lifting it here.
func (s *Store) ImportPerson(person string, p policy.Policy) (bool, error) {
	return s.setPerson(person, p, policy.Import, false)
}

func (s *Store) setPerson(person string, p policy.Policy, mode policy.WriteMode, confirmed bool) (bool, error) {
	if err := p.Validate(); err != nil {
		return false, err
	}
	return s.updatePerson(person, confirmed, func(former policy.Policy, m *policy.MDMLayer[policy.Policy]) (policy.Policy, error) {
		next, err := policy.LocalizePolicy(former, p, m, mode)
		if mode == policy.Import {
			next = next.WithoutLifts()
		}
		return next, err
	})
}

// UpdateLocal changes, by change, the policy the administrator gave
// person, as the system keeps it up to date (an initial image consumed):
// never what the MDM gives, which change does not see and which no copy
// of it takes; change tells whether it changed something. It reports
// whether the policy changed.
func (s *Store) UpdateLocal(person string, change func(*policy.Policy) bool) (bool, error) {
	return s.updatePerson(person, false, func(former policy.Policy, _ *policy.MDMLayer[policy.Policy]) (policy.Policy, error) {
		p := former
		p.Islets = maps.Clone(p.Islets)
		if !change(&p) {
			return former, nil
		}
		return p, nil
	})
}

// updatePerson writes the policy of person that next makes of the one the
// administrator gave, checked alone and with what the MDM gives, as the
// configuration of the computer is (setComputer); unchanged, nothing is
// checked nor written. It reports whether the policy changed.
func (s *Store) updatePerson(person string, confirmed bool, next func(former policy.Policy, m *policy.MDMLayer[policy.Policy]) (policy.Policy, error)) (bool, error) {
	if !validPerson(person) {
		return false, errors.New("Personne inconnue.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.mdm.personLayer(person)
	p, err := next(s.people[person], m)
	if err != nil {
		return false, err
	}
	if reflect.DeepEqual(s.people[person], p) {
		return false, nil
	}
	if err := p.Validate(); err != nil {
		return false, err
	}
	resolved := policy.ResolvePolicy(p, m)
	if err := resolved.Validate(); err != nil {
		return false, err
	}
	if err := s.missingFiles(p.Files()); err != nil {
		return false, err
	}
	undo, err := s.presenceLifted(person, s.personNow(person), resolved, false, confirmed)
	if err != nil {
		return false, err
	}
	if err := write(filepath.Join(s.dir, peopleDir, person+".json"), p, reflect.DeepEqual(p, policy.Policy{})); err != nil {
		undo()
		return false, err
	}
	clear(s.revisions)
	if reflect.DeepEqual(p, policy.Policy{}) {
		delete(s.people, person)
	} else {
		s.people[person] = p
	}
	s.pruneFiles()
	return true, nil
}

// Remove removes the policy of person, removed from this computer: that of
// the administrator, with the copy of the rules of the MDM she held
// (mdm_copy.go); what the MDM gives her stays its own, until it says
// otherwise.
func (s *Store) Remove(person string) error {
	if !validPerson(person) {
		return errors.New("Personne inconnue.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The copy of the rules of the MDM she held goes with her; her own
	// document stays the MDM's.
	if err := s.dropCopy(person); err != nil {
		return err
	}
	if _, ok := s.people[person]; !ok {
		return nil
	}
	if err := write(filepath.Join(s.dir, peopleDir, person+".json"), nil, true); err != nil {
		return err
	}
	clear(s.revisions)
	delete(s.people, person)
	s.pruneFiles()
	return nil
}

// Computer is the configuration of the computer in force, with what the
// MDM gives and locks (mdm.go).
func (s *Store) Computer() policy.Computer {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.computerNow()
	c.Locked = nil
	return c
}

// AdministrationClosed tells whether the MDM allows no administration on
// this computer (policy.Computer.LocalAdministration): from its signed
// document alone.
func (s *Store) AdministrationClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.computerNow().LocalAdministrationClosed()
}

// OnAdminMinutesChanged applies the persisted limit at startup and each
// change. The callback runs under the store lock and must not reenter it.
func (s *Store) OnAdminMinutesChanged(apply func(int)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.adminMinutes = apply
	apply(s.computerNow().AdminDurationMinutes())
}

// OnEveryone gives the store the people of the computer, those no policy
// names included: a setting of the computer locked for everyone goes with
// their own choices too (own_choices.go). list runs under the store lock and
// must not reenter it.
func (s *Store) OnEveryone(list func() []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.everyone = list
}

// SetComputer replaces the configuration of the computer by p, already read
// strictly, the configuration in force as read (Computer) and changed; an
// empty one removes it. It reports whether it changed. Without a MDM,
// nothing is above the administrator: what it imposed, it changes or
// lifts here (ARCHITECTURE.md 8.2); with one, as Set.
func (s *Store) SetComputer(p policy.Computer) (bool, error) {
	return s.setComputer(p, policy.Administer)
}

// ImportComputer is SetComputer for a configuration from a folder, or
// back to the one before it: what the MDM locks stays, never refused
// (ARCHITECTURE.md 8.6).
func (s *Store) ImportComputer(p policy.Computer) (bool, error) {
	return s.setComputer(p, policy.Import)
}

func (s *Store) setComputer(p policy.Computer, mode policy.WriteMode) (bool, error) {
	if err := p.Validate(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setComputerLocked(p, mode)
}

// SetTimeServers is the only computer setting this request may change.
// The check and the write share the lock with local and MDM policy edits.
func (s *Store) SetTimeServers(t policy.TimeServers) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.computerNow()
	if c.TimeServersImposed() {
		return false, policy.Refused(errors.New("Serveurs d’heure fixés par l’administrateur."), policy.SetBy(c.Locked, "timeServers"), "Serveurs d’heure fixés par votre organisation.")
	}
	c = c.Normalized()
	c.TimeServers = nil
	if len(t.Names) > 0 {
		if err := t.Validate(); err != nil {
			return false, err
		}
		c.TimeServers = &policy.Setting[policy.TimeServers]{Value: policy.TimeServers{Names: slices.Clone(t.Names), Authority: t.Authority}}
	}
	return s.setComputerLocked(c, policy.Administer)
}

func (s *Store) setComputerLocked(p policy.Computer, mode policy.WriteMode) (bool, error) {
	p, err := policy.LocalizeComputer(s.computer, p, s.mdm.computerLayer(), mode)
	if err != nil {
		return false, err
	}
	if err := p.Validate(); err != nil {
		return false, err
	}
	if err := policy.ResolveComputer(p, s.mdm.computerLayer()).Validate(); err != nil {
		return false, err
	}
	if reflect.DeepEqual(s.computer, p) {
		return false, nil
	}
	if err := write(filepath.Join(s.dir, computerFile), p, reflect.DeepEqual(p, policy.Computer{})); err != nil {
		return false, err
	}
	clear(s.revisions)
	before := s.computerNow().AdminDurationMinutes()
	s.computer = p
	if after := s.computerNow().AdminDurationMinutes(); s.adminMinutes != nil && before != after {
		s.adminMinutes(after)
	}
	return true, nil
}

// Organization is the configuration of the organisation in force: with an
// MDM, its own (mdm.go).
func (s *Store) Organization() policy.Organization {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.organizationNow()
	o.Locked = nil
	return o
}

// SetOrganization replaces the configuration of the organisation by o,
// already read strictly, preserving the keys already revoked.
// It reports whether the configuration changed. With an MDM, the identity
// and the trust of the organisation are its own: refused unless the same
// (ARCHITECTURE.md 2.1).
func (s *Store) SetOrganization(o policy.Organization) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mdm != nil {
		if unchanged(o, s.organizationNow()) {
			return false, nil
		}
		return false, policy.ErrLockedByOrganization
	}
	o.Locked = nil
	o = KeepRevoked(o, s.organization)
	if err := o.Validate(); err != nil {
		return false, err
	}
	if reflect.DeepEqual(s.organization, o) {
		return false, nil
	}
	if err := s.missingFiles(o.Files()); err != nil {
		return false, err
	}
	if err := write(filepath.Join(s.dir, organizationFile), o, reflect.DeepEqual(o, policy.Organization{})); err != nil {
		return false, err
	}
	clear(s.revisions)
	s.organization = o
	if s.anchor != nil {
		s.anchor.Raise(anchorGroup, s.facts(s.mdm))
	}
	s.pruneFiles()
	return true, nil
}

// ImportOrganization is SetOrganization for a configuration from a
// folder, or back to the one before it: with an MDM, it changes nothing,
// never refused (ARCHITECTURE.md 8.6).
func (s *Store) ImportOrganization(o policy.Organization) (bool, error) {
	if s.Managed() {
		return false, nil
	}
	return s.SetOrganization(o)
}

// KeepRevoked is o with the keys that former revoked added to its own: a
// key once revoked is never trusted again on this computer.
func KeepRevoked(o, former policy.Organization) policy.Organization {
	keys := slices.Clone(o.RevokedKeys)
	for _, revoked := range former.RevokedKeys {
		if !slices.ContainsFunc(keys, func(key string) bool { return strings.EqualFold(key, revoked) }) {
			keys = append(keys, revoked)
		}
	}
	o.RevokedKeys = keys
	return o
}

// Revision changes with the policy that applies to person and with the
// configurations of the computer and of its organisation, and with what
// the MDM locks of them: the first bytes
// of the SHA-256 of its JSON. The same policy gives the same revision,
// after a restart of osixia-atoll-agent too.
func (s *Store) Revision(person string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.revisions[person]; ok {
		return r
	}
	data, err := json.Marshal(struct {
		Policy       policy.Policy       `json:"policy"`
		Computer     policy.Computer     `json:"computer"`
		Organization policy.Organization `json:"organization"`
	}{s.personNow(person), s.computerNow(), s.organizationNow()})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	r := hex.EncodeToString(sum[:8])
	if len(s.revisions) < maxPeople {
		s.revisions[person] = r
	}
	return r
}

// write replaces path by the document p whole: written aside, flushed,
// then renamed; an empty one removes the file.
func write(path string, p any, empty bool) error {
	if empty {
		err := os.Remove(path)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			err = syncDir(filepath.Dir(path))
		}
		return agentipc.Explain("policy: removal", agentipc.NotSaved, err)
	}
	data, err := json.Marshal(p)
	if err != nil {
		return agentipc.Explain("policy: writing", agentipc.NotSaved, err)
	}
	if len(data) > policy.MaxSize {
		return errors.New("Politique trop volumineuse.")
	}
	return writeBytes(path, data)
}

// writeBytes replaces path by data whole: written aside, flushed, then
// renamed.
func writeBytes(path string, data []byte) error {
	return agentipc.Explain("policy: writing", agentipc.NotSaved, writeFile(path, data))
}

func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".policy-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(f.Name())
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		os.Remove(f.Name())
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
