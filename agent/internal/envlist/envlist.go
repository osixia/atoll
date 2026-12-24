// Package envlist holds the environments osixia-atoll-agent trusts and the stable
// index of each, which numbers its network link (gate.Tap, gate.Guest): the
// environments of base, given at start, then the islets added by an
// authorised request (ARCHITECTURE.md 12.10). An index never moves: adding
// or removing an islet changes no other link. osixia-atoll-agent alone chooses the
// identifier and the index of an islet; neither the islet file nor the
// interface names them.
package envlist

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/osixia/atoll/contracts/strictjson"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/catalog"
	"github.com/osixia/atoll/contracts/isletarch"
	"github.com/osixia/atoll/contracts/isletfile"
)

// MaxIndex bounds the indices of the environments, against exhaustion; the
// computer and the captive portal VM take the last two (HostIndex,
// PortalIndex), never an environment.
const MaxIndex = 64

const (
	HostIndex   = MaxIndex - 2
	PortalIndex = MaxIndex - 1
)

// IsletPrefix starts the identifier of an islet added, followed by
// agentipc.IsletIDLength characters drawn at random (newID).
const IsletPrefix = agentipc.IsletIDPrefix

var (
	validID   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	validSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

// Entry is a trusted environment and its index; Islet marks one added, which
// may be removed, as against those of base. Publisher and PublisherIslet
// name the signed image of an islet added from a manifest osixia-atoll-agent
// verified (osixia/debian); empty for one unverified, and for those of
// base. Instance is the name the policy designates it by (ARCHITECTURE.md
// 12.11), kept from then on and given to no other of its person: that of
// the entry it was added for, else drawn at random when it is added, so
// that every islet may be set by the policy.
//
// Version and Ephemeral, of a verified islet only, are those of the manifest
// osixia-atoll-agent verified; Fresh tells that it never ran since it was added or
// reset (SetManagedFresh, Opened, Reset). Together they tell whether it is in its state of
// base (InBaseState): nothing of the person in it, so that it may take the
// new version of its publisher (ARCHITECTURE.md 12.9). A list written before
// them has none: its islets are taken as used.
type Entry struct {
	ID             string `json:"id"`
	Index          int    `json:"index"`
	Islet          bool   `json:"islet,omitempty"`
	Publisher      string `json:"publisher,omitempty"`
	PublisherIslet string `json:"publisherIslet,omitempty"`
	// PublisherKey pins the full public key that signed the initial manifest.
	PublisherKey string `json:"publisherKey,omitempty"`
	Instance     string `json:"instance,omitempty"`
	Version      string `json:"version,omitempty"`
	// Tag is the tag of its catalog the person chose for it to follow
	// (ARCHITECTURE.md 12.9, « Étiquettes »), latest when empty; a tag of
	// the policy goes first.
	Tag string `json:"tag,omitempty"`
	// CatalogGenerated is the date, Unix seconds, of the newest signed
	// catalog that gave the islet a version, at its addition or by an
	// update (ARCHITECTURE.md 12.9): no update comes from an older one.
	// Zero while none has: added from a file without a catalog.
	CatalogGenerated int64 `json:"catalogGenerated,omitempty"`
	Ephemeral        bool  `json:"ephemeral,omitempty"`
	Backups          bool  `json:"backups,omitempty"`
	// Limits are what its manifest forbids, of the version it has.
	isletfile.Limits
	Fresh bool `json:"fresh,omitempty"`
	// A portable import can resume until the first start, but the disk
	// may already contain the person's work.
	Restored bool `json:"restored,omitempty"`
	// System is that of its manifest verified here, linux or windows
	// (ARCHITECTURE.md 12.7): what its VM was defined for.
	System       string `json:"system,omitempty"`
	Architecture string `json:"architecture,omitempty"`
	// Image and Parent are the prints of the image the islet stands on and
	// of the one it is a layer over (ARCHITECTURE.md 12.9), from its
	// manifest verified here: those the images common to the people keep
	// for it (ARCHITECTURE.md 2.1). Parent is spelled base, as before, for
	// the list to read.
	Image  string `json:"image,omitempty"`
	Parent string `json:"base,omitempty"`
	// Person is the one whose islet it is (ARCHITECTURE.md 2.1), osixia-atoll-agent's
	// identifier: the agent serves it to that person alone. Empty for those
	// of base, of development, to all.
	Person     string `json:"person,omitempty"`
	DomainUUID string `json:"domainUUID,omitempty"`
	QEMUUser   int    `json:"qemuUser,omitempty"`
	// Defining tells that the agent began to define the VM of the islet
	// (BeginDefine) and has not bound it yet (BindDomain): its domain and
	// its directory may exist, which its removal looks for by its
	// identifier (ARCHITECTURE.md 12.10, « Révocation lors du retrait »).
	Defining bool `json:"defining,omitempty"`
	// Reference is the print of the image the disk of a managed islet stands
	// on, when it is not Image: a frozen image above it (ARCHITECTURE.md 12.11).
	Reference string `json:"reference,omitempty"`
	// Previous is the former version a renewal kept aside (ARCHITECTURE.md
	// 12.9, « Îlot utilisé »), nil without.
	Previous *Previous `json:"previous,omitempty"`
	// GuestService tells that the system of the islet answered once, seen
	// by osixia-atoll-agent on its ports: from then on its network and its
	// USB devices wait for it at each start (ARCHITECTURE.md 11.1,
	// « Réglages de démarrage vérifiés à chaque démarrage »). Only the
	// administrator takes it off (SetGuestService), never the islet.
	GuestService bool `json:"guestService,omitempty"`
	// Imposed tells that the policy imposed the islet when it was made, by
	// the system or again from an export, never one its person had added,
	// even imposed since; Withdraw, that a policy refuses it, or no longer
	// imposes it, and has it erased, by whom (withdrawals.go).
	Imposed  bool   `json:"imposed,omitempty"`
	Withdraw string `json:"withdraw,omitempty"`
}

// Previous is the former version of a renewed islet: what it was, and when it
// was kept, Unix seconds.
type Previous struct {
	RevertID  string `json:"revertId,omitempty"`
	Version   string `json:"version"`
	Ephemeral bool   `json:"ephemeral,omitempty"`
	Backups   bool   `json:"backups,omitempty"`
	isletfile.Limits
	Image    string `json:"image"`
	Parent   string `json:"base,omitempty"`
	KeptUnix int64  `json:"keptUnix"`
}

// AllowsBackups is required to save, restore or reset (ARCHITECTURE.md
// 11.2.5). An entry without an explicit wish grants none of these.
func (e Entry) AllowsBackups() bool {
	return e.Islet && e.Backups && !e.Ephemeral
}

// ReferenceOrImage is the print of the image the disk stands on.
func (e Entry) ReferenceOrImage() string {
	if e.Reference != "" {
		return e.Reference
	}
	return e.Image
}

// SetReference keeps the frozen image the disk of the islet id stands on.
func (l *List) SetReference(id, owner, print string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || !l.entries[i].Islet || l.entries[i].Person != owner || print == "" {
		return errors.New("invalid islet reference")
	}
	if l.entries[i].Reference == print {
		return nil
	}
	old := l.entries[i]
	l.entries[i].Reference = print
	if err := l.save(); err != nil {
		l.entries[i] = old
		return err
	}
	return nil
}

// BindDomain pins the identity of the system domain to its reservation.
func (l *List) BindDomain(id, owner, uuid string, uid int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || !l.entries[i].Islet || l.entries[i].Person != owner || uuid == "" || uid <= 0 {
		return errors.New("invalid managed domain reservation")
	}
	old := l.entries[i]
	if old.DomainUUID == uuid && old.QEMUUser == uid {
		return nil
	}
	if old.DomainUUID != "" || old.QEMUUser != 0 {
		return errors.New("managed domain identity changed")
	}
	for _, e := range l.entries {
		if e.DomainUUID == uuid || e.QEMUUser == uid {
			return errors.New("managed domain identity is already assigned")
		}
	}
	l.entries[i].DomainUUID, l.entries[i].QEMUUser, l.entries[i].Defining = uuid, uid, false
	if err := l.save(); err != nil {
		l.entries[i] = old
		return err
	}
	return nil
}

// BeginDefine records, before the VM of the islet id of owner is defined,
// that its domain and its directory may exist from now on, until it is
// bound (BindDomain): written first, so that an agent cut meanwhile still
// removes them with the islet.
func (l *List) BeginDefine(id, owner string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || !l.entries[i].Islet || l.entries[i].Person != owner || owner == "" || l.entries[i].DomainUUID != "" {
		return errors.New("invalid managed domain reservation")
	}
	if l.entries[i].Defining && !l.unsynced {
		return nil
	}
	old := l.entries[i]
	l.entries[i].Defining = true
	if err := l.save(); err != nil {
		l.entries[i] = old
		return err
	}
	return nil
}

// InBaseState tells whether a verified islet holds nothing of the person:
// one that starts afresh at each opening, or one that never ran since it was
// added or reset.
func (e Entry) InBaseState() bool {
	return e.Islet && e.Publisher != "" && e.Version != "" && (e.Ephemeral || e.Fresh && !e.Restored)
}

// Used tells an islet of a publisher worked in: its new versions only by a
// renewal (ARCHITECTURE.md 12.9, « Îlot utilisé »).
func (e Entry) Used() bool {
	return e.Islet && e.Publisher != "" && e.Version != "" && !e.Ephemeral && (!e.Fresh || e.Restored)
}

// Identity names an islet by its publisher: both empty, or both given; and
// the instance of the policy it is made for, its version and whether it
// starts afresh at each opening, on a verified islet only.
type Identity struct {
	Publisher, Islet, Instance string
	PublisherKey               string
	Version                    string
	// Tag, chosen by the person, of an islet of a publisher only.
	Tag string
	// CatalogGenerated, of an islet of a publisher only: the date, Unix
	// seconds, of the signed catalog that offered the version added, zero
	// without one (ARCHITECTURE.md 12.9).
	CatalogGenerated int64
	Ephemeral        bool
	// Backups is the manifest wish, including for unsigned islets.
	Backups bool
	// Limits are those of the manifest, of any islet, verified or not.
	Limits isletfile.Limits
	// Image and Parent, of any islet, verified or not.
	Image, Parent string
	// System, of its manifest, linux or windows.
	System       string
	Architecture string
	// Person, whose islet it is.
	Person string
	// Imposed: it is added because the policy imposes it (Entry.Imposed).
	Imposed bool
}

// ErrInstanceTaken refuses an instance name another islet has.
var ErrInstanceTaken = errors.New("instance name taken")

// validIdentity: no identity, or a publisher and an islet as a manifest
// gives them, on an islet added only.
func (e Entry) validIdentity() bool {
	if e.Tag != "" && (!catalog.TagPattern.MatchString(e.Tag) || e.Tag == catalog.Latest) {
		return false
	}
	if e.Publisher == "" && e.PublisherIslet == "" {
		return e.Version == "" && e.Tag == "" && !e.Ephemeral && (e.Instance == "" || e.Islet && validID.MatchString(e.Instance) && validPerson(e.Person))
	}
	if e.Version != "" && !isletfile.ValidVersion(e.Version) {
		return false
	}
	if e.Instance != "" && !validID.MatchString(e.Instance) {
		return false
	}
	return e.Islet && validSlug.MatchString(e.Publisher) && validSlug.MatchString(e.PublisherIslet)
}

// validPerson is an identifier of osixia-atoll-agent (persons.go).
func validPerson(p string) bool {
	if len(p) == 0 || len(p) > 32 {
		return false
	}
	for _, r := range p {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// List is the trusted environments, kept in a file of root alone.
type List struct {
	path    string
	mu      sync.Mutex
	entries []Entry
	// withdrawn are the islets the policy had erased (withdrawals.go).
	withdrawn []Withdrawn
	// erased are those the MDM is still to be told of (withdrawals.go).
	erased []Erased
	// A rename followed by a failed directory sync can leave a reset on
	// disk but rolled back in memory. Persist again before the next start.
	unsynced bool
}

type file struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
	// Withdrawn are the islets erased by the policy, their people not told yet.
	Withdrawn []Withdrawn `json:"withdrawn,omitempty"`
	// Erased are those the MDM is not told of yet.
	Erased []Erased `json:"erased,omitempty"`
}

const version = 1

// Open reads the list from path. Without a file yet, the environments of
// base are numbered in their order, as osixia-atoll-agent numbered them before the
// list (their links keep their addresses), and the file is written. With a
// file, an environment of base it lacks is added at the first free index;
// one it holds keeps its index; one of base no longer given is no longer
// trusted, its index freed, no other moving (the Debian, Ubuntu and
// Internet of scripts/vm.sh, which came from their recipes since).
func Open(path string, base []string) (*List, error) {
	if len(base) > HostIndex {
		return nil, errors.New("too many environments of base")
	}
	l := &List{path: path}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		for i, id := range base {
			l.entries = append(l.entries, Entry{ID: id, Index: i})
		}
	case err != nil:
		return nil, err
	default:
		var f file
		if err := strictjson.Unmarshal(data, &f); err != nil {
			return nil, fmt.Errorf("environment list: %w", errors.Join(err, errors.New("invalid file")))
		}
		if f.Version != version {
			return nil, errors.New("environment list: unknown version")
		}
		l.entries, l.withdrawn, l.erased = f.Entries, f.Withdrawn, f.Erased
	}
	if err := checkWithdrawn(l.entries, l.withdrawn, l.erased); err != nil {
		return nil, err
	}
	if err := check(l.entries); err != nil {
		return nil, err
	}
	l.entries = slices.DeleteFunc(l.entries, func(e Entry) bool { return !e.Islet && !slices.Contains(base, e.ID) })
	for _, id := range base {
		if l.find(id) >= 0 {
			continue
		}
		index, err := l.free()
		if err != nil {
			return nil, err
		}
		l.entries = append(l.entries, Entry{ID: id, Index: index})
	}
	// An islet added before the instances drawn at random receives one,
	// once (ARCHITECTURE.md 12.11).
	for i, e := range l.entries {
		if e.Islet && e.Instance == "" && validPerson(e.Person) {
			instance, err := l.newInstance(e.Person)
			if err != nil {
				return nil, err
			}
			l.entries[i].Instance = instance
		}
	}
	if err := check(l.entries); err != nil {
		return nil, err
	}
	return l, l.save()
}

// newInstance draws an instance name no islet of person has: 16 hexadecimal
// digits, which the policy accepts as a key. The caller holds l.mu.
func (l *List) newInstance(person string) (string, error) {
	for range 8 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		instance := hex.EncodeToString(b[:])
		if !slices.ContainsFunc(l.entries, func(o Entry) bool { return o.Instance == instance && o.Person == person }) {
			return instance, nil
		}
	}
	return "", errors.New("no instance name free")
}

// isletIDAlphabet is what the identifier of an islet is drawn from.
const isletIDAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// newID draws an identifier for an islet: IsletPrefix and 8 characters of
// isletIDAlphabet, uniform, one no environment of the list has and known
// does not name. The caller holds l.mu.
func (l *List) newID(known func(string) bool) (string, error) {
	for range 8 {
		var b [agentipc.IsletIDLength]byte
		for i := range b {
			// Rejection keeps the draw uniform: 252 = 7 × 36.
			for {
				var r [1]byte
				if _, err := rand.Read(r[:]); err != nil {
					return "", err
				}
				if r[0] < 252 {
					b[i] = isletIDAlphabet[r[0]%36]
					break
				}
			}
		}
		id := IsletPrefix + string(b[:])
		if l.find(id) < 0 && (known == nil || !known(id)) {
			return id, nil
		}
	}
	return "", errors.New("no islet identifier free")
}

// Instances gives the instance name of each islet of person, by identifier.
func (l *List) Instances(person string) map[string]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]string{}
	for _, e := range l.entries {
		if e.Islet && e.Instance != "" && e.Person == person {
			out[e.ID] = e.Instance
		}
	}
	return out
}

// check refuses a list that names an environment twice, gives two the same
// index, or an index out of bounds or reserved.
func check(entries []Entry) error {
	if len(entries) > HostIndex {
		return errors.New("environment list: too many environments")
	}
	ids, indices, instances := map[string]bool{}, map[int]bool{}, map[string]bool{}
	for _, e := range entries {
		if e.Architecture != "" && !isletarch.Valid(e.System, e.Architecture) || e.Defining && (!e.Islet || e.DomainUUID != "") || !validID.MatchString(e.ID) || ids[e.ID] || e.Index < 0 || e.Index >= HostIndex || indices[e.Index] || !e.validIdentity() || e.Instance != "" && instances[e.Person+"/"+e.Instance] || e.Person != "" && !validPerson(e.Person) {
			return errors.New("environment list: invalid entry")
		}
		ids[e.ID], indices[e.Index] = true, true
		if e.Instance != "" {
			instances[e.Person+"/"+e.Instance] = true
		}
	}
	return nil
}

func (l *List) find(id string) int {
	return slices.IndexFunc(l.entries, func(e Entry) bool { return e.ID == id })
}

// free gives the lowest index no environment takes.
func (l *List) free() (int, error) {
	for i := range HostIndex {
		if !slices.ContainsFunc(l.entries, func(e Entry) bool { return e.Index == i }) {
			return i, nil
		}
	}
	return 0, errors.New("no room for another environment")
}

// Entries gives the environments, in the order of their indices.
func (l *List) Entries() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := slices.Clone(l.entries)
	slices.SortFunc(out, func(a, b Entry) int { return a.Index - b.Index })
	return out
}

// IDs gives the identifiers of the environments, in the order of their
// indices.
func (l *List) IDs() []string {
	var ids []string
	for _, e := range l.Entries() {
		ids = append(ids, e.ID)
	}
	return ids
}

// Serves tells whether the environment id is one person is served: theirs,
// or one of base; false for an unknown one.
func (l *List) Serves(id, person string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	return i >= 0 && (!l.entries[i].Islet || l.entries[i].Person == person)
}

// Owned reports whether id is an islet belonging to person, excluding
// identifiers reserved for the shared environments.
func (l *List) Owned(id, person string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	return person != "" && i >= 0 && l.entries[i].Islet && l.entries[i].Person == person
}

// Index gives the index of an environment.
func (l *List) Index(id string) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if i := l.find(id); i >= 0 {
		return l.entries[i].Index, true
	}
	return 0, false
}

// Add trusts one islet more, under an identifier drawn at random and never
// given again (ARCHITECTURE.md 12.10), and the lowest free index, with its
// identity, and writes the list before giving it: an islet the list does
// not hold once written has no link. known tells an identifier something
// else still names (the history of the updates, when it reads), drawn
// again; nil, none.
func (l *List) Add(identity Identity, known func(id string) bool) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := entryOf(identity)
	if !e.valid() {
		return Entry{}, errors.New("invalid islet identity")
	}
	// An instance of the policy, once by person.
	if e.Instance != "" && slices.ContainsFunc(l.entries, func(o Entry) bool { return o.Instance == e.Instance && o.Person == e.Person }) {
		return Entry{}, ErrInstanceTaken
	}
	// Else one drawn at random, for the policy to set it.
	if e.Instance == "" {
		instance, err := l.newInstance(e.Person)
		if err != nil {
			return Entry{}, err
		}
		e.Instance = instance
	}
	index, err := l.free()
	if err != nil {
		return Entry{}, err
	}
	id, err := l.newID(known)
	if err != nil {
		return Entry{}, err
	}
	e.ID, e.Index = id, index
	l.entries = append(l.entries, e)
	if err := l.save(); err != nil {
		l.entries = l.entries[:len(l.entries)-1]
		return Entry{}, err
	}
	return e, nil
}

// Opened records the islets the session saw running. For a managed domain
// the agent records this itself: a late report, or a state still unknown
// to the interface, must not undo a reset.
func (l *List) Opened(running []string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	before := slices.Clone(l.entries)
	changed := false
	for i, e := range l.entries {
		if e.DomainUUID == "" && e.Fresh && slices.Contains(running, e.ID) {
			l.entries[i].Fresh, changed = false, true
		}
	}
	if !changed {
		return nil
	}
	if err := l.save(); err != nil {
		l.entries = before
		return err
	}
	return nil
}

// Reset acknowledges the reset of an islet of the session. A managed
// domain's reset has already been recorded under its operation lock. A
// delayed acknowledgement cannot put a disk used since back at its base.
func (l *List) Reset(id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || !l.entries[i].Islet {
		return errors.New("unknown islet")
	}
	if l.entries[i].DomainUUID != "" {
		return nil
	}
	return l.setFresh(i, true, false)
}

// SetManagedFresh records first use (before starting) or a successful
// reset. The caller serializes both with disk replacement. Check the
// binding under the list lock too: identifiers are reused after removal.
func (l *List) SetManagedFresh(id, owner, uuid string, fresh bool) error {
	return l.setManagedFresh(id, owner, uuid, fresh, false)
}

// SetGuestService records whether the Osixia Atoll service of the managed
// islet id, of owner and of its domain uuid, answered once (Entry.GuestService).
func (l *List) SetGuestService(id, owner, uuid string, on bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || !l.entries[i].Islet || l.entries[i].Person != owner || uuid == "" || l.entries[i].DomainUUID != uuid {
		return errors.New("managed domain identity changed")
	}
	if l.entries[i].GuestService == on && !l.unsynced {
		return nil
	}
	before := l.entries[i]
	l.entries[i].GuestService = on
	if err := l.save(); err != nil {
		l.entries[i] = before
		return err
	}
	return nil
}

// BeginManagedRestore protects the disk before the first write, including
// an interrupted import. Only a disk never started can take that import.
func (l *List) BeginManagedRestore(id, owner, uuid string) error {
	return l.setManagedFresh(id, owner, uuid, true, true)
}

func (l *List) setManagedFresh(id, owner, uuid string, fresh, restored bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || !l.entries[i].Islet || l.entries[i].Person != owner || uuid == "" || l.entries[i].DomainUUID != uuid {
		return errors.New("managed domain identity changed")
	}
	if restored && !l.entries[i].Fresh {
		return errors.New("only a new islet takes a restored disk")
	}
	return l.setFresh(i, fresh, restored)
}

func (l *List) setFresh(i int, fresh, restored bool) error {
	before := l.entries[i]
	if before.Fresh == fresh && before.Restored == restored && !l.unsynced {
		return nil
	}
	l.entries[i].Fresh, l.entries[i].Restored = fresh, restored
	if err := l.save(); err != nil {
		l.entries[i] = before
		return err
	}
	return nil
}

// Updated records the version a verified islet took (isletupdate.Check),
// whether it starts afresh, and its image and base; still never run, it
// stays in its state of base.
func (l *List) Updated(id, version string, ephemeral, backups bool, limits isletfile.Limits, image, base string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || !l.entries[i].Islet || l.entries[i].Publisher == "" || !isletfile.ValidVersion(version) {
		return errors.New("unknown islet")
	}
	before := l.entries[i]
	l.entries[i].Version, l.entries[i].Ephemeral, l.entries[i].Backups = version, ephemeral, backups
	l.entries[i].Limits = limits
	l.entries[i].Image, l.entries[i].Parent = image, base
	l.entries[i].Restored = false
	if err := l.save(); err != nil {
		l.entries[i] = before
		return err
	}
	return nil
}

// CatalogSeen records that a signed catalog of date generated, Unix
// seconds, gave the islet id its version: the date kept only grows, so
// that no older catalog brings back an older version.
func (l *List) CatalogSeen(id string, generated int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || !l.entries[i].Islet || l.entries[i].Publisher == "" {
		return errors.New("unknown islet")
	}
	if generated <= l.entries[i].CatalogGenerated {
		return nil
	}
	before := l.entries[i]
	l.entries[i].CatalogGenerated = generated
	if err := l.save(); err != nil {
		l.entries[i] = before
		return err
	}
	return nil
}

// Renewed records the islet id made again over a new version, in its state
// of base; keep keeps what it was as its former version, replacing any, at
// now; without, any former version is forgotten.
func (l *List) Renewed(id, version string, ephemeral, backups bool, limits isletfile.Limits, image, base string, keep bool, now int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || !l.entries[i].Islet || l.entries[i].Publisher == "" || !isletfile.ValidVersion(version) {
		return errors.New("unknown islet")
	}
	before := l.entries[i]
	l.entries[i].Previous = nil
	if keep {
		l.entries[i].Previous = &Previous{Version: before.Version, Ephemeral: before.Ephemeral, Backups: before.Backups, Limits: before.Limits, Image: before.Image, Parent: before.Parent, KeptUnix: now}
	}
	l.entries[i].Version, l.entries[i].Ephemeral, l.entries[i].Backups = version, ephemeral, backups
	l.entries[i].Limits = limits
	l.entries[i].Image, l.entries[i].Parent = image, base
	l.entries[i].Fresh, l.entries[i].Restored = true, false
	if err := l.save(); err != nil {
		l.entries[i] = before
		return err
	}
	return nil
}

// Reverted records the islet id back on its former version, worked in.
func (l *List) Reverted(id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || l.entries[i].Previous == nil {
		return errors.New("no former version")
	}
	before := l.entries[i]
	p := *before.Previous
	l.entries[i].Version, l.entries[i].Ephemeral, l.entries[i].Backups = p.Version, p.Ephemeral, p.Backups
	l.entries[i].Limits = p.Limits
	l.entries[i].Image, l.entries[i].Parent = p.Image, p.Parent
	l.entries[i].Fresh, l.entries[i].Restored, l.entries[i].Previous = false, false, nil
	if err := l.save(); err != nil {
		l.entries[i] = before
		return err
	}
	return nil
}

// DropPrevious forgets the former version of the islet id.
func (l *List) DropPrevious(id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 {
		return errors.New("unknown islet")
	}
	if l.entries[i].Previous == nil {
		return nil
	}
	before := l.entries[i]
	l.entries[i].Previous = nil
	if err := l.save(); err != nil {
		l.entries[i] = before
		return err
	}
	return nil
}

// Remove no longer trusts an islet added; an environment of base stays.
// The caller has first erased what it keeps for it, so that an islet given
// its index later inherits nothing.
func (l *List) Remove(id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || !l.entries[i].Islet {
		return errors.New("unknown islet")
	}
	before := slices.Clone(l.entries)
	l.entries = slices.Delete(l.entries, i, i+1)
	if err := l.save(); err != nil {
		l.entries = before
		return err
	}
	return nil
}

// save writes the list atomically, readable by root alone.
func (l *List) save() error {
	return agentipc.Explain("islets: list", agentipc.NotSaved, l.writeFile())
}

func (l *List) writeFile() error {
	b, err := json.Marshal(file{Version: version, Entries: l.entries, Withdrawn: l.withdrawn, Erased: l.erased})
	if err != nil {
		return err
	}
	dir := filepath.Dir(l.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".environments-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), l.path); err != nil {
		return err
	}
	l.unsynced = true
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	err = d.Sync()
	l.unsynced = err != nil
	return err
}

// Arch is the signed architecture, AMD64 for the existing native-only records.
func (e Entry) Arch() string { return isletarch.Effective(e.Architecture) }

// BeginRevert gives one stable operation identifier to an interrupted return.
func (l *List) BeginRevert(id string) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || l.entries[i].Previous == nil {
		return "", errors.New("no former version")
	}
	old := l.entries[i].Previous
	if old.RevertID != "" {
		return old.RevertID, nil
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	next := *old
	next.RevertID = hex.EncodeToString(nonce[:])
	l.entries[i].Previous = &next
	if err := l.save(); err != nil {
		l.entries[i].Previous = old
		return "", err
	}
	return next.RevertID, nil
}
