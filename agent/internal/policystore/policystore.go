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
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"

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
	// revisions keeps the revision of each person, computed once after
	// each change rather than at each response.
	revisions map[string]string
	// upload is the file being added (files.go), lastFile the last one
	// kept, checked the files whose print was checked.
	upload   *upload
	lastFile string
	pins     map[string]int
	checked  map[string]bool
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
	if s.organization, err = policy.LoadOrganization(filepath.Join(dir, organizationFile)); err != nil {
		return nil, fmt.Errorf("configuration of the organisation: %w", err)
	}
	return s, nil
}

// movedToComputer are the settings a policy of a person gave before they
// went to the configurations of the computer and of its organisation
// (ARCHITECTURE.md 8.1): read
// from a policy written before, they are left out, said, rather than refuse
// the start; the administrator gives them again to the computer. The
// catalogs added and removed went to the space of the person
// (ARCHITECTURE.md 12.9): to add, or remove, again.
var movedToComputer = []string{"publicName", "isolation", "updateDownloadDeferral", "updateInstallDeferral", "updateMaxAge", "organization", "revokedKeys", "background", "catalogs", "catalogsRemoved"}

// loadPerson reads the policy of a person strictly, but for the settings
// moved to the computer.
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
	for _, key := range movedToComputer {
		if _, ok := fields[key]; ok {
			delete(fields, key)
			dropped = append(dropped, key)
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
		log.Printf("policy: %s: settings that left the policy left out, to give again: %v", filepath.Base(path), dropped)
	}
	return p, err
}

// computerKeys are the settings of the configuration of the computer.
var computerKeys = []string{"imposed", "prepareUpdateKey", "export", "import", "inventoryNumber", "publicName", "isolation", "updateDownloadDeferral", "updateInstallDeferral", "updateMaxAge", "updateCheckHours", "updateBootMinutes", "adminMinutes", "portalMinutes", "backupHours", "updateDownloadMiB", "updateNoticeMinutes", "batteryWarning", "batteryShutdown", "beforeOpening", "usbFallbackOff", "startScreenReader", "startVoiceSpeed", "startHighContrast", "startSound", "startScreenOff", "memoryReserve", "blockedModules"}

// loadComputer reads the configuration of the computer strictly; a file of
// the policy of the computer there was before, under the same name, keeps
// its settings of the computer alone, the others left out, said, rather
// than refuse the start.
func loadComputer(path string) (policy.Computer, error) {
	c, err := policy.LoadComputer(path)
	if err == nil {
		return c, nil
	}
	data, readErr := os.ReadFile(path)
	var fields map[string]json.RawMessage
	if readErr != nil || len(data) > policy.MaxSize || json.Unmarshal(data, &fields) != nil {
		return policy.Computer{}, err
	}
	kept := map[string]json.RawMessage{}
	var dropped []string
	for key, value := range fields {
		if slices.Contains(computerKeys, key) {
			kept[key] = value
		} else {
			dropped = append(dropped, key)
		}
	}
	if len(dropped) == 0 {
		return policy.Computer{}, err
	}
	data, marshalErr := json.Marshal(kept)
	if marshalErr != nil {
		return policy.Computer{}, err
	}
	c, err = policy.ParseComputer(data)
	if err == nil {
		slices.Sort(dropped)
		log.Printf("policy: %s: settings that are not of the computer left out: %v", filepath.Base(path), dropped)
	}
	return c, err
}

// validPerson: an identifier of osixia-atoll-agent (persons.go), lowercase letters
// and figures, 1 to 32.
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

// Effective is the policy that applies to person: theirs, the only one.
func (s *Store) Effective(person string) policy.Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.people[person]
}

// Get is the policy of person, refused for an identifier not valid.
func (s *Store) Get(person string) (policy.Policy, error) {
	if !validPerson(person) {
		return policy.Policy{}, errors.New("Personne inconnue.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.people[person], nil
}

// WithInitialImages supplies the images still promised by imported policies,
// including policies of people whose encrypted data is in quarantine. Keep
// the policy set stable while the caller decides which cached images to delete.
func (s *Store) WithInitialImages(use func(map[string]bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	images := map[string]bool{}
	for _, p := range s.people {
		for _, rule := range p.Islets {
			if rule.InitialImage != "" {
				images[rule.InitialImage] = true
			}
		}
	}
	use(images)
}

// Set replaces the policy of person by p, already read strictly; an empty
// one removes it. It reports whether the policy changed.
func (s *Store) Set(person string, p policy.Policy) (bool, error) {
	if !validPerson(person) {
		return false, errors.New("Personne inconnue.")
	}
	if err := p.Validate(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if reflect.DeepEqual(s.people[person], p) {
		return false, nil
	}
	if err := s.missingFiles(p.Files()); err != nil {
		return false, err
	}
	if err := write(filepath.Join(s.dir, peopleDir, person+".json"), p, reflect.DeepEqual(p, policy.Policy{})); err != nil {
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

// Computer is the configuration of the computer.
func (s *Store) Computer() policy.Computer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.computer
}

// OnAdminMinutesChanged applies the persisted limit at startup and each
// change. The callback runs under the store lock and must not reenter it.
func (s *Store) OnAdminMinutesChanged(apply func(int)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.adminMinutes = apply
	apply(s.computer.AdminDurationMinutes())
}

// SetComputer replaces the configuration of the computer by p, already read
// strictly; an empty one removes it. It reports whether it changed.
func (s *Store) SetComputer(p policy.Computer) (bool, error) {
	return s.setComputer(p, false)
}

// SetComputerLocally protects imposed computer limits, inventory number and boot delay against local edits.
func (s *Store) SetComputerLocally(p policy.Computer) (bool, error) {
	return s.setComputer(p, true)
}

func (s *Store) setComputer(p policy.Computer, local bool) (bool, error) {
	if err := p.Validate(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if local && policy.Imposed(s.computer.PrepareUpdateKey, s.computer.Imposed) &&
		(!policy.Imposed(p.PrepareUpdateKey, p.Imposed) || !reflect.DeepEqual(s.computer.PrepareUpdateKey, p.PrepareUpdateKey)) {
		return false, errors.New("La préparation des clés de mise à jour est fixée par l’administrateur.")
	}
	if local && !p.KeepsImposedLimits(s.computer) {
		return false, errors.New("Ce réglage est fixé par l’administrateur.")
	}
	if local {
		for _, name := range []string{policy.RuleDownloadDeferral, policy.RuleInstallDeferral, policy.RuleMaxAge, policy.RuleCheckHours, policy.RuleBootMinutes} {
			old, _ := s.computer.UpdateRule(name)
			next, _ := p.UpdateRule(name)
			if policy.Imposed(*old, s.computer.Imposed) && (!policy.Imposed(*next, p.Imposed) || !reflect.DeepEqual(*old, *next)) {
				return false, errors.New("Ce délai est fixé par l’administrateur.")
			}
		}
	}
	if local && policy.Imposed(s.computer.InventoryNumber, s.computer.Imposed) &&
		(!policy.Imposed(p.InventoryNumber, p.Imposed) || !reflect.DeepEqual(s.computer.InventoryNumber, p.InventoryNumber)) {
		return false, errors.New("Ce numéro est fixé par l’administrateur.")
	}
	if reflect.DeepEqual(s.computer, p) {
		return false, nil
	}
	if err := write(filepath.Join(s.dir, computerFile), p, reflect.DeepEqual(p, policy.Computer{})); err != nil {
		return false, err
	}
	clear(s.revisions)
	if s.adminMinutes != nil && s.computer.AdminDurationMinutes() != p.AdminDurationMinutes() {
		s.adminMinutes(p.AdminDurationMinutes())
	}
	s.computer = p
	return true, nil
}

// Organization is the configuration of the organisation.
func (s *Store) Organization() policy.Organization {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.organization
}

// SetOrganization replaces the configuration of the organisation by o,
// already read strictly, preserving the keys already revoked.
// It reports whether the configuration changed.
func (s *Store) SetOrganization(o policy.Organization) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := slices.Clone(o.RevokedKeys)
	for _, revoked := range s.organization.RevokedKeys {
		if !slices.ContainsFunc(keys, func(key string) bool { return strings.EqualFold(key, revoked) }) {
			keys = append(keys, revoked)
		}
	}
	o.RevokedKeys = keys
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
	s.pruneFiles()
	return true, nil
}

// Revision changes with the policy that applies to person and with the
// configurations of the computer and of its organisation: the first bytes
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
	}{s.people[person], s.computer, s.organization})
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
	dir := filepath.Dir(path)
	if empty {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return syncDir(dir)
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if len(data) > policy.MaxSize {
		return errors.New("Politique trop volumineuse.")
	}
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

// WithOptionalVault keeps this person's obligation stable while committing a
// removal. A concurrent policy change waits until the commit has ended.
func (s *Store) WithOptionalVault(person string, remove func() error) error {
	if !validPerson(person) {
		return errors.New("Personne inconnue.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if required, _ := s.people[person].VaultNow(); required {
		return errors.New("Le code de déverrouillage est imposé par l’administrateur.")
	}
	return remove()
}
