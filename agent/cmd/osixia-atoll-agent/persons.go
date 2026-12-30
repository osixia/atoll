package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/osixia/atoll/contracts/agentipc"
	contract "github.com/osixia/atoll/contracts/enrollment"
	"github.com/osixia/atoll/contracts/strictjson"
	"log"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/accounts"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// The people of the computer (ARCHITECTURE.md 2.1, 6.1): one person, one
// Linux account, never several people on the same account; a person is an
// identifier osixia-atoll-agent gives, never a name nor an account. Their
// vault, their policy and their admission are named
// by it. osixia-atoll-agent alone knows which person is open since the computer
// started, never told by the interface.
//
// On our ISO, the first person is made at the first start; the others,
// each with their own account (person_account.go), and their
// administrator-managed lifecycle come from the administrator. In an added
// session, the person of each account of the Linux is made when its Osixia
// Atoll session first asks something, and found again by its number
// (ServeAccount, AccountPerson).

const personsVersion = 1

// maxPersons bounds the people of the computer.
const maxPersons = 32

type personsFile struct {
	Version int             `json:"version"`
	People  []*personEntry  `json:"people"`
	Removed map[string]bool `json:"removed,omitempty"`
	// NextUID is the number the next account of a person takes, on our ISO
	// (personAccounts): only ever higher, never given twice.
	NextUID int `json:"nextUID,omitempty"`
	// RemovedAccounts are the accounts of people removed whose cleaning
	// is pending (person_remove.go), until done.
	RemovedAccounts map[string]int `json:"removedAccounts,omitempty"`
	// RemovedLinuxAccounts are the accounts of the Linux of people removed
	// in an added session whose cleaning is pending: where their space in
	// clear is (people/<uid>/<person>), never an account to remove, which is
	// the Linux's.
	RemovedLinuxAccounts map[string]int `json:"removedLinuxAccounts,omitempty"`
	// FileImports are the operations of the imports of the people of
	// organization files (organization_file.go), their ImportID begun by
	// one; FileRemoved, the people a file removed before any started, the
	// default person among them. Neither ends the new computer.
	FileImports []string        `json:"fileImports,omitempty"`
	FileRemoved map[string]bool `json:"fileRemoved,omitempty"`
}

type personEntry struct {
	ID string `json:"id"`
	// Name is what the start window shows, a label only: never used to
	// decide anything.
	Name     string `json:"name,omitempty"`
	ImportID string `json:"importID,omitempty"`
	// MDM: added by the MDM (AddEnrolled), when the computer enrolled or
	// since, under the identifier it gives her, that of her policy.
	MDM bool `json:"mdm,omitempty"`
	// Addition is the SHA-256 of the signed document by which the MDM added
	// her to a computer already enrolled (mdm_addition.go), for the same
	// received again to be told; none for a person of the enrollment.
	Addition []byte `json:"addition,omitempty"`
	// UID is the number of their Linux account, on our ISO only
	// (person_account.go).
	UID int `json:"uid,omitempty"`
	// LinuxAccount is the number of the account of the Linux whose person
	// they are, in an added session only (ServeAccount): given by the
	// Linux, never by osixia-atoll-agent.
	LinuxAccount int `json:"linuxAccount,omitempty"`
	// Start is what they did at their first start (StartChoice).
	Start *startChoice `json:"start,omitempty"`
}

type startChoice struct {
	Welcomed bool `json:"welcomed,omitempty"`
}

// UnmarshalJSON leaves out what it does not know, which the strict reading
// of the file would refuse: a file written with former fields must not keep
// osixia-atoll-agent from starting.
func (c *startChoice) UnmarshalJSON(data []byte) error {
	type fields startChoice
	return json.Unmarshal(data, (*fields)(c))
}

type persons struct {
	path string
	// ticket is « Commencer maintenant » (StartNext), boot tells the start
	// of the computer it was made in, now the time.
	ticket string
	boot   func() string
	now    func() time.Time
	mu     sync.Mutex
	f      personsFile
	// current is the person of this start: in an added session, that of
	// the account served (ServeAccount); on our ISO, the only one, the one
	// of a ticket, else the one chosen on « Qui êtes-vous ? », once
	// (Choose); read without lock.
	current atomic.Pointer[string]
	// fromTicket: this start is that of a ticket, the person let in by it.
	fromTicket bool
	// chosen: the person of this start was chosen on « Qui êtes-vous ? »
	// (Choose), not the only one of the computer; changing: an
	// organization file changes the people meanwhile (holdForFile), no one
	// is chosen.
	chosen, changing bool
	// expected is the person the MDM adds whose addition is accepted and
	// not ended (mdm_addition.go), "" for none: her place and her
	// identifier are kept for her, so that it can always end.
	expected string
	// drawn is told, with mu held, the identifiers an import drew, before
	// anything is prepared under them (applyKeptPeople); nil for nothing.
	drawn func(ids []string) error
	// accounts: each person has their own Linux account, on our ISO
	// (GiveAccounts), whose number is given when they are added; published
	// tells the system of an account given (person_account.go).
	accounts  bool
	published func(id string, uid int)
	// linuxAccount is the account of the Linux served, in an added session
	// (ServeAccount): its person alone is listed, but to the administrator
	// mode (ListAll); -1 for an account not valid, no one listed.
	linuxAccount int
	// lookup tells the name of an account of the Linux, and whether the
	// Linux no longer has it (accountOf); names keeps what it told a
	// little while, for the list of the administrator mode.
	lookup func(uid int) (name string, gone bool)
	names  map[int]accountName
	// anchor keeps how many people were removed and the next account
	// number, where an older copy of the disk cannot give them back
	// (Protect); nil without.
	anchor policystore.Anchor
}

// accountName is what the Linux told of an account, at.
type accountName struct {
	name string
	gone bool
	at   time.Time
}

// ticket is « Commencer maintenant »: the next start is that of Person, made
// in the start Boot at At (Unix seconds).
type ticket struct {
	Person string `json:"person"`
	Boot   string `json:"boot"`
	At     int64  `json:"at"`
}

// ticketLife is how soon the next start must come for a ticket to count:
// the interface asks it right after; later, the computer was turned off.
const ticketLife = 10 * time.Minute

// bootID tells this start of the computer from the others.
func bootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return string(bytes.TrimSpace(b))
}

// openPersons reads the people kept at path; none, makes the first. The
// person of this start is the only one, or that of a ticket made in the
// start before, used once.
func openPersons(path string) (*persons, error) {
	return openPersonsWith(path, path+".next", bootID, time.Now)
}

func openPersonsWith(path, ticketPath string, boot func() string, now func() time.Time) (*persons, error) {
	p := &persons{path: path, ticket: ticketPath, boot: boot, now: now, lookup: accountOf}
	data, err := readSmall(path, 256<<10)
	switch {
	case errors.Is(err, os.ErrNotExist):
		id, err := newPersonID()
		if err != nil {
			return nil, err
		}
		p.f = personsFile{Version: personsVersion, People: []*personEntry{{ID: id}}}
		if err := p.save(); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		if err := strictjson.Unmarshal(data, &p.f); err != nil || p.f.Version != personsVersion || len(p.f.People) == 0 || len(p.f.People) > maxPersons || len(p.f.Removed) > 1024 {
			return nil, errors.New("persons: invalid file")
		}
		seen, uids, linux := map[string]bool{}, map[int]bool{}, map[int]bool{}
		if p.f.NextUID != 0 && (p.f.NextUID < personUIDFirst || p.f.NextUID > personUIDLast+1) {
			return nil, errors.New("persons: invalid file")
		}
		for _, e := range p.f.People {
			if e == nil || !validImportID(e.ImportID) || !validPersonID(e.ID) || seen[e.ID] || !validSavedPersonName(e.Name) ||
				e.UID != 0 && (e.UID < personUIDFirst || e.UID >= p.f.NextUID || uids[e.UID]) ||
				e.LinuxAccount < 0 || e.LinuxAccount != 0 && (e.UID != 0 || linux[e.LinuxAccount]) ||
				len(e.Addition) != 0 && (!e.MDM || len(e.Addition) != sha256.Size) ||
				e.MDM && (e.Name == "" || e.ImportID != "" || e.LinuxAccount != 0) {
				return nil, errors.New("persons: invalid file")
			}
			seen[e.ID], uids[e.UID], linux[e.LinuxAccount] = true, e.UID != 0, e.LinuxAccount != 0
		}
	}
	for id := range p.f.Removed {
		if !validPersonID(id) || p.find(id) != nil {
			return nil, errors.New("persons: invalid removed identity")
		}
	}
	if len(p.f.FileImports) > maxFileImports || len(p.f.FileRemoved) > 1024 {
		return nil, errors.New("persons: invalid organization people")
	}
	for _, op := range p.f.FileImports {
		if _, err := hex.DecodeString(op); err != nil || len(op) != 32 {
			return nil, errors.New("persons: invalid organization people")
		}
	}
	for id := range p.f.FileRemoved {
		if !validPersonID(id) {
			return nil, errors.New("persons: invalid organization people")
		}
	}
	for id, uid := range p.f.RemovedAccounts {
		if !p.f.Removed[id] || uid < personUIDFirst || uid >= p.f.NextUID {
			return nil, errors.New("persons: invalid removed account")
		}
	}
	for id, uid := range p.f.RemovedLinuxAccounts {
		if !p.f.Removed[id] || uid < 1 || uid > 1<<31-2 || p.f.RemovedAccounts[id] != 0 {
			return nil, errors.New("persons: invalid removed account")
		}
	}
	if len(p.f.People) == 1 {
		p.setCurrent(p.f.People[0].ID)
	}
	p.takeTicket()
	return p, nil
}

func (p *persons) setCurrent(id string) { p.current.Store(&id) }

// takeTicket takes « Commencer maintenant » once: made in another start, a
// little before, for a person here; removed whatever it says.
func (p *persons) takeTicket() {
	data, err := readSmall(p.ticket, 4096)
	if err != nil {
		return
	}
	_ = os.Remove(p.ticket)
	var t ticket
	if json.Unmarshal(data, &t) != nil {
		return
	}
	age := p.now().Sub(time.Unix(t.At, 0))
	if t.Boot == "" || t.Boot == p.boot() || age < 0 || age > ticketLife || p.find(t.Person) == nil {
		return
	}
	p.setCurrent(t.Person)
	p.fromTicket = true
}

// find is the entry of id, nil for none.
func (p *persons) find(id string) *personEntry {
	for _, e := range p.f.People {
		if e.ID == id {
			return e
		}
	}
	return nil
}

var (
	errPersonChosen  = errors.New("Une personne est déjà ouverte : redémarrez l’ordinateur pour en changer.")
	errPersonUnknown = errors.New("Personne inconnue.")
	errPersonName    = errors.New("Donnez un prénom de 64 caractères au plus.")
	errPersonsFull   = errors.New("Il n’y a plus de place pour une autre personne sur cet ordinateur.")
	errPeopleChange  = errors.New("Les personnes de cet ordinateur changent en ce moment : réessayez dans un instant.")
)

// Choose sets the person of this start, on « Qui êtes-vous ? »: once, never
// another until the computer starts again (ARCHITECTURE.md 6.0.1).
func (p *persons) Choose(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.changing {
		return errPeopleChange
	}
	if p.Current() != "" {
		return errPersonChosen
	}
	if p.find(id) == nil {
		return errPersonUnknown
	}
	p.setCurrent(id)
	p.chosen = true
	return nil
}

// holdForFile holds the people for an organization file taken at the
// welcome screen of a new computer (useOrganizationFile): refused once a
// person was chosen on « Qui êtes-vous ? » or let in by a ticket; no one
// is chosen until release.
func (p *persons) holdForFile() (release func(), err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.chosen || p.fromTicket || p.changing {
		return nil, errNotNew
	}
	p.changing = true
	return func() {
		p.mu.Lock()
		p.changing = false
		p.mu.Unlock()
	}, nil
}

// settleAfterFile makes the only person, once an organization file changed
// the people at the welcome screen, the person of this start, as at a
// start (openPersonsWith).
func (p *persons) settleAfterFile() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Current() == "" && len(p.f.People) == 1 {
		p.setCurrent(p.f.People[0].ID)
	}
}

// cleanName bounds the name given to a person: a label, printable, trimmed.
func cleanName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 64 || !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", false
	}
	return name, true
}

// Add adds a person named name; their identifier.
func (p *persons) Add(name string) (string, error) {
	name, ok := cleanName(name)
	if !ok {
		return "", errPersonName
	}
	return p.add(&personEntry{Name: name})
}

// add adds e, a new person, under an identifier drawn now (freshID); it.
func (p *persons) add(e *personEntry) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	id, err := p.freshID()
	if err != nil {
		return "", err
	}
	e.ID = id
	if err := p.insert(e); err != nil {
		return "", err
	}
	return id, nil
}

// freshID draws the identifier of a new person, with p.mu held: none of a
// person here nor removed.
func (p *persons) freshID() (string, error) {
	for range 8 {
		next, err := newPersonID()
		if err != nil {
			return "", err
		}
		if p.find(next) == nil && !p.wasRemoved(next) {
			return next, nil
		}
	}
	return "", errPersonsFull
}

// room refuses entries the computer has no place for (errPersonsFull) or,
// on our ISO, no account number (errNoAccountLeft), those of the person
// expected kept, the people leaving for them (replace) not counted; with
// p.mu held.
func (p *persons) room(leaving []*personEntry, entries ...*personEntry) error {
	n := len(entries)
	if p.expected != "" && p.find(p.expected) == nil && !slices.ContainsFunc(entries, func(e *personEntry) bool { return e.ID == p.expected }) {
		n++
	}
	if len(p.f.People)-len(leaving)+n > maxPersons {
		return errPersonsFull
	}
	if p.accounts && max(p.f.NextUID, personUIDFirst)+n-1 > personUIDLast {
		return errNoAccountLeft
	}
	return nil
}

// insert adds the new people entries, with p.mu held, the only way a
// person is added: each identifier valid, of no one here nor removed, nor
// twice; each takes her account, on our ISO; all are kept together, then
// their accounts published. A failure before the rename keeps none.
func (p *persons) insert(entries ...*personEntry) error { return p.replace(nil, entries...) }

// onDrawn sets drawn.
func (p *persons) onDrawn(f func(ids []string) error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.drawn = f
}

// replaceable gives the people that those of an organization file, or of an
// enrollment, take the place of (ARCHITECTURE.md 6.0): the unnamed person
// of a new computer and the people of the files before, but those of the
// import operation; with p.mu held.
func (p *persons) replaceable(operation string) []*personEntry {
	var leaving []*personEntry
	for _, e := range p.f.People {
		if e.ImportID == "" && e.Name == "" || p.ofFile(e) && (operation == "" || !strings.HasPrefix(e.ImportID, operation+":")) {
			leaving = append(leaving, e)
		}
	}
	return leaving
}

// errRegistrySync means the new people are visible but a power cut could
// still bring the previous registry back. Keep the recovery records.
var errRegistrySync = errors.New("L’enregistrement des personnes a été interrompu. Redémarrez cet ordinateur.")

// replace is insert, the people leaving, none of whom started, removed for
// the entries in the same write: at no moment is there more than
// maxPersons, nor no one. Their cleaning follows that of any removal
// (personDeletion.Resume).
func (p *persons) replace(leaving []*personEntry, entries ...*personEntry) error {
	if err := p.room(leaving, entries...); err != nil {
		return err
	}
	for _, e := range leaving {
		if e.Start != nil && e.Start.Welcomed {
			return errPersonUnknown
		}
	}
	if len(leaving) != 0 && len(p.f.People)-len(leaving)+len(entries) == 0 {
		return errPersonUnknown
	}
	if len(p.f.Removed)+len(leaving) > 1024 {
		return errRemovedFull
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if !validPersonID(e.ID) || p.find(e.ID) != nil || p.wasRemoved(e.ID) || seen[e.ID] || e.ID == p.expected && !e.MDM {
			return errPersonUnknown
		}
		seen[e.ID] = true
	}
	before := p.f
	before.Removed, before.FileRemoved = maps.Clone(p.f.Removed), maps.Clone(p.f.FileRemoved)
	before.RemovedAccounts, before.RemovedLinuxAccounts = maps.Clone(p.f.RemovedAccounts), maps.Clone(p.f.RemovedLinuxAccounts)
	for _, e := range entries {
		if err := p.giveAccount(e); err != nil {
			p.f = before
			return err
		}
	}
	stay := slices.DeleteFunc(slices.Clone(p.f.People), func(e *personEntry) bool { return slices.Contains(leaving, e) })
	p.f.People = append(stay, entries...)
	for _, e := range leaving {
		p.recordRemoved(e)
		if p.f.FileRemoved == nil {
			p.f.FileRemoved = map[string]bool{}
		}
		p.f.FileRemoved[e.ID] = true
	}
	if err := p.renameRegistry(); err != nil {
		p.f = before
		return err
	}
	// From the rename on, cleanup must see the new people, even if the
	// directory sync fails. Otherwise it erases their policies and codes.
	syncErr := syncDirectory(filepath.Dir(p.path))
	if slices.ContainsFunc(leaving, func(e *personEntry) bool { return e.ID == p.Current() }) {
		p.setCurrent("")
		p.fromTicket = false
	}
	for _, e := range entries {
		p.publishAccount(e)
	}
	if syncErr != nil {
		log.Printf("persons: registry directory not synced: %v", syncErr)
		return errRegistrySync
	}
	p.reached()
	return nil
}

// ServeAccount makes the account uid of the Linux the one served, in an
// added session (ARCHITECTURE.md 2.1, 6.2), at the start of
// osixia-atoll-agent: its person, found again by its number, is the person
// of this start; none yet, there is no person until its Osixia Atoll
// session first asks something (AccountPerson), and nothing of anyone is
// served. The account is the one logind shows on the screen, never told by
// the interface. No ticket counts here: there are none in an added
// session.
func (p *persons) ServeAccount(uid int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.current.Store(nil)
	p.fromTicket = false
	if uid < 1 {
		// Listed: no one.
		p.linuxAccount = -1
		return errors.New("persons: invalid account")
	}
	p.linuxAccount = uid
	if e := p.ofAccount(); e != nil {
		p.setCurrent(e.ID)
	}
	return nil
}

// ofAccount is the person of the account served, nil for none; with p.mu
// held.
func (p *persons) ofAccount() *personEntry {
	for _, e := range p.f.People {
		if p.linuxAccount > 0 && e.LinuxAccount == p.linuxAccount {
			return e
		}
	}
	return nil
}

// AccountPerson gives the account served (ServeAccount) its person, at the
// first request of its Osixia Atoll session (withAccountPerson): the one
// found at the start, else made now, once, and kept; made tells it was
// made by this call. The person of a file of before, bound to no account,
// is taken by the first account that asks, never by a second. An error
// leaves no person: nothing of anyone is served, and the next request
// tries again.
func (p *persons) AccountPerson() (id string, made bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.linuxAccount < 1 {
		return "", false, errors.New("persons: no account served")
	}
	if e := p.ofAccount(); e != nil {
		p.setCurrent(e.ID)
		return e.ID, false, nil
	}
	if len(p.f.People) == 1 && p.f.People[0].LinuxAccount == 0 && p.f.People[0].UID == 0 {
		e := p.f.People[0]
		e.LinuxAccount = p.linuxAccount
		if err := p.save(); err != nil {
			e.LinuxAccount = 0
			return "", false, err
		}
		log.Printf("persons: the person of before is now that of the account %d", p.linuxAccount)
		p.setCurrent(e.ID)
		return e.ID, true, nil
	}
	id, err = p.freshID()
	if err != nil {
		return "", false, err
	}
	if err := p.insert(&personEntry{ID: id, LinuxAccount: p.linuxAccount}); err != nil {
		return "", false, err
	}
	log.Printf("persons: a person made for the account %d", p.linuxAccount)
	p.setCurrent(id)
	return id, true, nil
}

// withAccountPerson gives the account served its person at the first
// request of its Osixia Atoll session, in an added session (AccountPerson),
// before anything of hers is read: the account is the one logind shows on
// the screen, checked by withScreen around, never told by the request.
// made follows a person made, as a person chosen on our ISO, before the
// request goes on; two requests at once wait for it. Without a person,
// the request is served as before one is: nothing of anyone.
func withAccountPerson(call func(context.Context, *agentv1.Request) *agentv1.Response, p *persons, made func(id string)) func(context.Context, *agentv1.Request) *agentv1.Response {
	var mu sync.Mutex
	var ready atomic.Bool
	var failed bool
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if !ready.Load() {
			mu.Lock()
			if !ready.Load() {
				id, fresh, err := p.AccountPerson()
				switch {
				case err != nil:
					if !failed {
						log.Printf("person of the account served: %v", err)
					}
					failed = true
				default:
					if fresh && made != nil {
						made(id)
					}
					ready.Store(true)
				}
			}
			mu.Unlock()
		}
		return call(ctx, r)
	}
}

// restoreImportedPerson is used only after authenticating the encrypted
// import and preparing a new activation for the original local identity.
func (p *persons) restoreImportedPerson(id, name string) error {
	name, ok := cleanName(name)
	if !ok {
		return errPersonUnknown
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.insert(&personEntry{ID: id, Name: name}); err != nil {
		return err
	}
	return syncTransferDirectory(filepath.Dir(p.path))
}

// Rename names the person id; a label only.
func (p *persons) Rename(id, name string) error {
	name, ok := cleanName(name)
	if !ok {
		return errPersonName
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.find(id)
	if e == nil {
		return errPersonUnknown
	}
	former := e.Name
	e.Name = name
	if err := p.save(); err != nil {
		e.Name = former
		return err
	}
	return nil
}

// StartNext makes « Commencer maintenant »: the next start is that of id.
func (p *persons) StartNext(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.find(id) == nil {
		return errPersonUnknown
	}
	data, err := json.Marshal(ticket{Person: id, Boot: p.boot(), At: p.now().Unix()})
	if err != nil {
		return err
	}
	return writeAtomic(p.ticket, data)
}

// Known tells whether id is a person of this computer.
// New tells a computer no one has come to yet: the new computer that alone
// accepts an organization file (ARCHITECTURE.md 6.0). The file starts with
// one person, unnamed, until the end of their first start (Welcomed); one
// added, imported or removed by the administrator came too. The people of
// an organization file or of an enrollment do not end it, nor their
// removal by another file, until one of them ends her first start.
func (p *persons) New() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id := range p.f.Removed {
		if !p.f.FileRemoved[id] {
			return false
		}
	}
	defaults := 0
	for _, e := range p.f.People {
		if e.Start != nil && e.Start.Welcomed {
			return false
		}
		switch {
		case e.ImportID == "" && e.Name == "":
			defaults++
		case !p.ofFile(e) && !e.MDM:
			return false
		}
	}
	return defaults <= 1
}

// maxFileImports bounds the organization files whose people came, each
// replacing the one before.
const maxFileImports = 64

// ofFile tells a person of an organization file; with p.mu held.
func (p *persons) ofFile(e *personEntry) bool {
	operation, _, ok := strings.Cut(e.ImportID, ":")
	return ok && slices.Contains(p.f.FileImports, operation)
}

// FileImport records operation as that of the people of an organization
// file, before they are imported.
func (p *persons) FileImport(operation string) error {
	if _, err := hex.DecodeString(operation); err != nil || len(operation) != 32 {
		return errPersonUnknown
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if slices.Contains(p.f.FileImports, operation) {
		return nil
	}
	if len(p.f.FileImports) >= maxFileImports {
		return errPersonsFull
	}
	p.f.FileImports = append(p.f.FileImports, operation)
	if err := p.save(); err != nil {
		p.f.FileImports = p.f.FileImports[:len(p.f.FileImports)-1]
		return err
	}
	return nil
}

// OfFile gives the people of the import operation of an organization file;
// all those of organization files for "".
func (p *persons) OfFile(operation string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var ids []string
	for _, e := range p.f.People {
		if p.ofFile(e) && (operation == "" || strings.HasPrefix(e.ImportID, operation+":")) {
			ids = append(ids, e.ID)
		}
	}
	return ids
}

// Default gives the unnamed person the computer starts with, "" for none.
func (p *persons) Default() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.f.People {
		if e.ImportID == "" && e.Name == "" {
			return e.ID
		}
	}
	return ""
}

// AddEnrolled adds id, named name, a person the MDM gives by the document
// whose digest is addition (mdm_addition.go), once the computer is enrolled
// (Enroll), under its identifier, that of her policy: by insert, as any person, her account given on our ISO. Added
// again, she is not made twice.
func (p *persons) AddEnrolled(id, name string, addition []byte) error {
	name, ok := cleanName(name)
	if !ok {
		return errPersonName
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.find(id); e != nil && e.MDM {
		return nil
	}
	return p.insert(&personEntry{ID: id, Name: name, MDM: true, Addition: slices.Clone(addition)})
}

// AddedBy tells whether id was added by the document of the MDM whose
// digest is given.
func (p *persons) AddedBy(id string, digest []byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.find(id)
	return e != nil && len(e.Addition) != 0 && bytes.Equal(e.Addition, digest)
}

// Expect keeps a place and the identifier id for a person the MDM adds,
// until she is added or no longer expected (Unexpect): refused for a person
// here, never replaced, for one removed, whose identifier never comes back,
// and for all that would refuse her once she is made (insert): her
// identifier, no place or no account number left.
func (p *persons) Expect(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.find(id) != nil:
		return errAdditionKnown
	case p.wasRemoved(id):
		return errAdditionRemoved
	case !validPersonID(id):
		return errPersonUnknown
	}
	if err := p.room(nil, &personEntry{ID: id}); err != nil {
		return err
	}
	p.expected = id
	return nil
}

// Unexpect ends Expect.
func (p *persons) Unexpect() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.expected = ""
}

// Enrolled tells whether id is a person the MDM added (AddEnrolled).
func (p *persons) Enrolled(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.find(id)
	return e != nil && e.MDM
}

// RestoreDefault brings back the unnamed person a computer starts with, in
// place of the people of an organization file, in the same write.
func (p *persons) RestoreDefault() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	leaving := p.replaceable("")
	unnamed := func(e *personEntry) bool { return e.ImportID == "" && e.Name == "" }
	var entries []*personEntry
	if slices.ContainsFunc(leaving, unnamed) {
		leaving = slices.DeleteFunc(leaving, unnamed)
	} else {
		id, err := p.freshID()
		if err != nil {
			return err
		}
		entries = append(entries, &personEntry{ID: id})
	}
	// Nothing left to change, they may come from a write that was not known
	// to last (errRegistrySync).
	if len(leaving)+len(entries) == 0 {
		return syncDirectory(filepath.Dir(p.path))
	}
	return p.replace(leaving, entries...)
}

// Enroll adds the people an enrollment gives, those not there yet, in place
// of the unnamed person and of the people of an organization file, none of
// them started, in the same write.
func (p *persons) Enroll(people []contract.Person) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var entries []*personEntry
	for _, person := range people {
		name, ok := cleanName(person.Name)
		if !ok {
			return errPersonName
		}
		if e := p.find(person.ID); e == nil || !e.MDM {
			entries = append(entries, &personEntry{ID: person.ID, Name: name, MDM: true})
		}
	}
	leaving := p.replaceable("")
	// As in RestoreDefault.
	if len(entries)+len(leaving) == 0 {
		return syncDirectory(filepath.Dir(p.path))
	}
	return p.replace(leaving, entries...)
}

func (p *persons) Known(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.find(id) != nil
}

// List gives the people, in the order they were added; in an added
// session, the person of the account served alone: nothing of the people of
// other accounts, not even that they exist, but to the administrator mode
// (ListAll).
func (p *persons) List() []*agentv1.PersonEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	var list []*agentv1.PersonEntry
	for _, e := range p.f.People {
		if p.linuxAccount != 0 && e.LinuxAccount != p.linuxAccount {
			continue
		}
		list = append(list, &agentv1.PersonEntry{Id: e.ID, Name: e.Name})
	}
	return list
}

// everyone names the people of every account, for the agent alone.
func (p *persons) everyone() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var ids []string
	for _, e := range p.f.People {
		ids = append(ids, e.ID)
	}
	return ids
}

// ListAll gives the people to the administrator mode: on our ISO, the
// same as List; in an added session, those of every account of the Linux
// (ARCHITECTURE.md 6.2), each of another account with the name of her
// account as the Linux tells it now, or that it no longer has it, for the
// administrator to recognise her and remove her. The account is the one
// kept with the person, given by the Linux, never by the interface.
func (p *persons) ListAll() []*agentv1.PersonEntry {
	p.mu.Lock()
	if p.linuxAccount == 0 {
		p.mu.Unlock()
		return p.List()
	}
	var list []*agentv1.PersonEntry
	var accounts []int
	for _, e := range p.f.People {
		list = append(list, &agentv1.PersonEntry{Id: e.ID, Name: e.Name})
		accounts = append(accounts, e.LinuxAccount)
	}
	p.mu.Unlock()
	for i, e := range list {
		if uid := accounts[i]; uid > 0 && uid != p.served() {
			e.AccountName, e.AccountGone = p.accountName(uid)
		}
	}
	return list
}

// served is the account of the Linux served, in an added session.
func (p *persons) served() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.linuxAccount
}

// accountNameLife is how long what the Linux told of an account is kept:
// the list is read at each change while the administrator mode is open.
const accountNameLife = time.Minute

// accountName is the name of the account uid, and whether the Linux no
// longer has it, asked at most once a minute; without p.mu, the Linux
// being asked.
func (p *persons) accountName(uid int) (string, bool) {
	now := p.now()
	p.mu.Lock()
	known, ok := p.names[uid]
	p.mu.Unlock()
	if ok && now.Sub(known.at) >= 0 && now.Sub(known.at) < accountNameLife {
		return known.name, known.gone
	}
	name, gone := p.lookup(uid)
	p.mu.Lock()
	if p.names == nil {
		p.names = map[int]accountName{}
	}
	p.names[uid] = accountName{name: name, gone: gone, at: now}
	p.mu.Unlock()
	return name, gone
}

// accountOf asks the Linux the account uid: its full name, as its login
// screen shows it, else its login, bounded as a name a person chooses
// (cleanName); gone when the Linux says it has no such account, never for
// another error, the account possibly missing a moment.
func accountOf(uid int) (string, bool) {
	u, err := accounts.LookupId(strconv.Itoa(uid))
	if err != nil {
		var unknown user.UnknownUserIdError
		return "", errors.As(err, &unknown)
	}
	full, _, _ := strings.Cut(u.Name, ",")
	if name, ok := cleanName(full); ok {
		return name, false
	}
	name, _ := cleanName(u.Username)
	return name, false
}

func (p *persons) save() error {
	if err := p.renameRegistry(); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(p.path)); err != nil {
		return agentipc.Explain("persons", agentipc.NotSaved, err)
	}
	p.reached()
	return nil
}

const personsGroup = "people"

// Protect compares the people read at the start to what this computer had
// reached (admin.Admin, floors.go; ARCHITECTURE.md 6.0.1, « Protection
// contre le retour arrière »): a person removed since an older copy of the
// disk would come back with it. Every change follows it from now on.
func (p *persons) Protect(anchor policystore.Anchor) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.anchor = anchor
	// A replacement may have renamed the registry without syncing it.
	err := syncDirectory(filepath.Dir(p.path))
	return errors.Join(err, anchor.Protect(personsGroup, p.facts(), err == nil))
}

// facts only go up: who was removed stays known, and no account number is
// given twice. With p.mu held.
func (p *persons) facts() map[string]uint64 {
	facts := map[string]uint64{}
	if n := len(p.f.Removed); n != 0 {
		facts["removed"] = uint64(n)
	}
	if p.f.NextUID > 0 {
		facts["account"] = uint64(p.f.NextUID)
	}
	return facts
}

// reached raises them once the registry lasts; with p.mu held.
func (p *persons) reached() {
	if p.anchor != nil {
		p.anchor.Raise(personsGroup, p.facts())
	}
}

func (p *persons) renameRegistry() error {
	data, err := json.Marshal(p.f)
	if err != nil {
		return err
	}
	return renameAtomic(p.path, data)
}

// Current is the person of this start, empty before one is chosen.
func (p *persons) Current() string {
	if c := p.current.Load(); c != nil {
		return *c
	}
	return ""
}

// entry is that of the person open, nil before one is chosen; with p.mu
// held.
func (p *persons) entry() *personEntry { return p.find(p.Current()) }

// Start is what the person open did at their first start.
func (p *persons) Start() *agentv1.StartChoice {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entry()
	if e == nil || e.Start == nil {
		return &agentv1.StartChoice{}
	}
	return &agentv1.StartChoice{Welcomed: e.Start.Welcomed}
}

// SetStart keeps what the person open did at their first start.
func (p *persons) SetStart(c *agentv1.StartChoice) error {
	next := &startChoice{Welcomed: c.GetWelcomed()}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entry()
	if e == nil {
		return errPersonUnknown
	}
	previous := e.Start
	// The end of a first start stays: the computer is no longer new
	// (New), whatever is asked after.
	if previous != nil && previous.Welcomed {
		next.Welcomed = true
	}
	e.Start = next
	if err := p.save(); err != nil {
		e.Start = previous
		return err
	}
	return nil
}

// newPersonID draws an identifier: 16 hexadecimal figures, which name no
// one.
func newPersonID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// validPersonID tells an identifier of a person, drawn here (newPersonID)
// or given by the MDM: one bound for both, that of the name of her account
// (personAccountName), within what the vault service accepts
// (internal/vault).
func validPersonID(id string) bool { return policy.ValidMDMPerson(id) }

// withPerson says in every response which person is open (Response.person),
// for the interface to find their space, what they did at their first
// start, and the people of the computer, with whether each is let in and
// has data from another computer waiting; the interface never names the
// person open. The administrator mode open by the administrator code
// (byAdminCode), the people of every account (ListAll).
func withPerson(call func(context.Context, *agentv1.Request) *agentv1.Response, p *persons, a *admissions, allowed func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var response *agentv1.Response
		if r.Action == agentv1.Action_ACTION_SET_START_CHOICE {
			err := p.SetStart(r.StartChoice)
			response = call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			}
		} else {
			response = call(ctx, r)
		}
		response.Person, response.StartChoice = p.Current(), p.Start()
		if allowed != nil && allowed() {
			response.Persons = p.ListAll()
		} else {
			response.Persons = p.List()
		}
		for _, e := range response.Persons {
			e.Admitted = a.isAdmitted(e.Id)
			e.ImportPending = a.pendingExists != nil && a.pendingExists(e.Id)
		}
		return response
	}
}

// personsActions are what « Qui êtes-vous ? » and adding a person need:
// whether Atoll is our ISO (an added session has one person by account),
// whether the administrator mode is open, the admissions, and what follows
// a person chosen.
type personsActions struct {
	iso      bool
	allowed  func() bool
	admitted *admissions
	remove   func(context.Context, string) error
	chosen   func(id string)
	// byCode: the administrator mode is open by the administrator code
	// (byAdminCode), which removing the person of another account of the
	// Linux needs, in an added session.
	byCode func() bool
}

var errOnePerson = errors.New("Sur ce Linux, chaque personne a son propre compte : ajoutez-la depuis les réglages du système.")

// errAccountPerson refuses removing the person of the session open, in an
// added session.
var errAccountPerson = errors.New("C’est la personne de cette session : elle ne peut pas être supprimée d’ici.")

// errAdminCode refuses removing the person of another account of the
// Linux without the administrator code.
var errAdminCode = errors.New("Choisissez d’abord un code administrateur, dans Administration.")

// errAccountName refuses renaming the person of an added session.
var errAccountName = errors.New("Sur ce Linux, votre nom est celui de votre session : changez-le depuis les réglages du système.")

// withPersons adds the actions of the people: ACTION_CHOOSE_PERSON, once
// per start; ACTION_ADD_PERSON and ACTION_START_PERSON, reserved to the
// administrator mode, on our ISO only (ARCHITECTURE.md 2.1);
// ACTION_REMOVE_PERSON, reserved to it, also in an added session for the
// person of another account.
func withPersons(call func(context.Context, *agentv1.Request) *agentv1.Response, p *persons, act personsActions) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var err error
		var added string
		switch r.Action {
		case agentv1.Action_ACTION_CHOOSE_PERSON:
			if err = p.Choose(r.PersonId); err == nil && act.chosen != nil {
				act.chosen(r.PersonId)
			}
		case agentv1.Action_ACTION_ADD_PERSON:
			switch {
			case !act.allowed():
				err = refusedReserved()
			case !act.iso:
				err = errOnePerson
			// A person added starts with no policy: the rules of another
			// are copied by duplicating her (person_duplicate.go).
			case r.PersonId != "":
				err = errPersonUnknown
			default:
				added, err = p.Add(r.PersonName)
			}
		case agentv1.Action_ACTION_RENAME_PERSON:
			// In an added session, the person is named by her account
			// of the Linux, never renamed here (ARCHITECTURE.md 2.1).
			switch {
			case !act.allowed():
				err = refusedReserved()
			case !act.iso:
				err = errAccountName
			default:
				err = p.Rename(r.PersonId, r.PersonName)
			}
		case agentv1.Action_ACTION_REMOVE_PERSON:
			switch {
			case act.allowed == nil || !act.allowed():
				err = refusedReserved()
			// In an added session, the person of the account on the
			// screen is that of this session, never removed by it; those
			// of the other accounts are, by the administrator alone
			// (ARCHITECTURE.md 6.2).
			case !act.iso && r.PersonId == p.Current():
				err = errAccountPerson
			case !act.iso && (act.byCode == nil || !act.byCode()):
				err = errAdminCode
			case act.remove == nil:
				err = errors.New("La suppression n’est pas disponible.")
			default:
				err = act.remove(ctx, r.PersonId)
			}
		case agentv1.Action_ACTION_START_PERSON:
			switch {
			case !act.allowed():
				err = refusedReserved()
			case !act.iso:
				err = errOnePerson
			default:
				err = p.StartNext(r.PersonId)
			}
		default:
			return call(ctx, r)
		}
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		response.PersonAdded = added
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
}

// environmentOwners is the list of the environments (envlist.List).
type environmentOwners interface {
	Index(id string) (int, bool)
	Serves(id, person string) bool
	Instances(person string) map[string]string
}

// withOwnIslets refuses a request that names an islet of another person
// (ARCHITECTURE.md 2.1): the interface of one, even compromised, could name
// those of another; osixia-atoll-agent serves the person open alone.
// Removing, resetting, devices, network, sends, updates: every environment
// a request names is checked, as unknown when not theirs.
func withOwnIslets(call func(context.Context, *agentv1.Request) *agentv1.Response, islets environmentOwners, personOf func() string) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		person := personOf()
		named := append(append([]string{r.Environment}, r.Running...), r.Started...)
		if f := r.FileSend; f != nil {
			named = append(named, f.Source, f.Destination)
		}
		if c := r.ClipboardSend; c != nil {
			named = append(named, c.Source, c.Destination)
		}
		for _, o := range r.IsletUpdateOffers {
			named = append(named, o.GetEnvironment())
		}
		// Only an environment of the list: a request also names private
		// networks and places by these fields.
		theirs := func(id string) bool {
			_, known := islets.Index(id)
			return id != "" && known && !islets.Serves(id, person)
		}
		for _, id := range named {
			if theirs(id) {
				log.Printf("islets: %v names %s, not of the person open", r.Action, id)
				response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
				response.Error = "Îlot inconnu."
				return ownResponse(response, theirs)
			}
		}
		response := ownResponse(call(ctx, r), theirs)
		if response != nil {
			// The names the policy designates the islets of the person by.
			response.IsletInstances = islets.Instances(person)
			if list, ok := islets.(*envlist.List); ok {
				response.IsletWithdrawals, response.IsletsByPolicy = withdrawalsOf(list, person)
			}
		}
		return response
	}
}

// ownResponse leaves out of response every islet of another person
// (ARCHITECTURE.md 2.1): the person open learns nothing of them, not even
// that they exist. theirs tells an islet of another. What it changes is
// copied first: the layers below may give their own state.
func ownResponse(response *agentv1.Response, theirs func(string) bool) *agentv1.Response {
	if response == nil {
		return nil
	}
	keep := func(ids []string) []string {
		if !slices.ContainsFunc(ids, theirs) {
			return ids
		}
		var out []string
		for _, id := range ids {
			if !theirs(id) {
				out = append(out, id)
			}
		}
		return out
	}
	keepMap := func(m map[string]string) map[string]string {
		if !slices.ContainsFunc(slices.Collect(maps.Keys(m)), theirs) {
			return m
		}
		out := map[string]string{}
		for id, v := range m {
			if !theirs(id) {
				out[id] = v
			}
		}
		return out
	}
	response.EnvironmentTaps = keepMap(response.EnvironmentTaps)
	response.LocalNetwork, response.NoNetwork = keep(response.LocalNetwork), keep(response.NoNetwork)
	response.NoWired, response.NoWifi = keep(response.NoWired), keep(response.NoWifi)
	response.CaptureAllowed, response.TunnelsOnly = keep(response.CaptureAllowed), keep(response.TunnelsOnly)
	theirUse := func(u *agentv1.Use) bool { return theirs(u.GetEnvironment()) }
	if slices.ContainsFunc(response.Vpns, func(v *agentv1.Vpn) bool { return slices.ContainsFunc(v.GetUses(), theirUse) }) {
		response.Vpns = slices.Clone(response.Vpns)
		for i, v := range response.Vpns {
			c := proto.Clone(v).(*agentv1.Vpn)
			c.Uses = slices.DeleteFunc(c.Uses, theirUse)
			response.Vpns[i] = c
		}
	}
	if slices.ContainsFunc(response.Places, func(p *agentv1.Place) bool { return slices.ContainsFunc(p.GetUses(), theirUse) }) {
		response.Places = slices.Clone(response.Places)
		for i, p := range response.Places {
			c := proto.Clone(p).(*agentv1.Place)
			c.Uses = slices.DeleteFunc(c.Uses, theirUse)
			response.Places[i] = c
		}
	}
	if u := response.UsbVm; u != nil && slices.ContainsFunc(u.Devices, func(d *agentv1.UsbDevice) bool { return theirs(d.GetEnvironment()) }) {
		c := proto.Clone(u).(*agentv1.UsbVm)
		for _, d := range c.Devices {
			if theirs(d.Environment) {
				d.Environment = ""
			}
		}
		response.UsbVm = c
	}
	if slices.ContainsFunc(response.FileSends, func(f *agentv1.FileSendState) bool { return theirs(f.GetSource()) || theirs(f.GetDestination()) }) {
		response.FileSends = slices.DeleteFunc(slices.Clone(response.FileSends), func(f *agentv1.FileSendState) bool {
			return theirs(f.GetSource()) || theirs(f.GetDestination())
		})
	}
	if slices.ContainsFunc(response.IsletUpdateCandidates, func(c *agentv1.IsletUpdateCandidate) bool { return theirs(c.GetEnvironment()) }) {
		response.IsletUpdateCandidates = slices.DeleteFunc(slices.Clone(response.IsletUpdateCandidates), func(c *agentv1.IsletUpdateCandidate) bool { return theirs(c.GetEnvironment()) })
	}
	if d := response.DeviceRules; d != nil && slices.ContainsFunc(slices.Collect(maps.Keys(d.Islets)), theirs) {
		c := proto.Clone(d).(*agentv1.DeviceRules)
		maps.DeleteFunc(c.Islets, func(id string, _ *agentv1.IsletDeviceRules) bool { return theirs(id) })
		response.DeviceRules = c
	}
	if a := response.Archipelagos; a != nil && (slices.ContainsFunc(slices.Collect(maps.Keys(a.Islets)), theirs) || slices.ContainsFunc(a.Open, theirs)) {
		c := proto.Clone(a).(*agentv1.Archipelagos)
		maps.DeleteFunc(c.Islets, func(id, _ string) bool { return theirs(id) })
		c.Open = keep(c.Open)
		response.Archipelagos = c
	}
	if theirs(response.Islet) {
		response.Islet = ""
	}
	return response
}

func validImportID(id string) bool {
	if id == "" {
		return true
	}
	operation, key, ok := strings.Cut(id, ":")
	// The key of the person in the export, not an identifier here.
	if !ok || len(operation) != 32 || !validExportKey(key) {
		return false
	}
	_, err := hex.DecodeString(operation)
	return err == nil
}

func validSavedPersonName(name string) bool {
	if name == "" {
		return true
	}
	normalized, ok := cleanName(name)
	return ok && normalized == name
}
