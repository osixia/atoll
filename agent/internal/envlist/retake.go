package envlist

import (
	"errors"

	"github.com/osixia/atoll/contracts/isletarch"
)

// Unmade tells an islet recorded whose VM was never bound to it: added, then
// its creation failed or was cut (ARCHITECTURE.md 12.10, « Ajouts figés »).
// Whether that creation left a domain or a disk, the list cannot tell.
func (e Entry) Unmade() bool {
	return e.Islet && e.Fresh && !e.Restored && e.DomainUUID == "" && e.QEMUUser == 0 && e.Reference == "" && e.Previous == nil && e.Withdraw == ""
}

// Retake gives the islet id, unmade, to a new addition of the same instance
// for the same person: as it is when identity is its own, else identity
// takes its place, under the same identifier and index, nothing else
// having been made of it. The caller has checked that it has no domain and
// no disk.
func (l *List) Retake(id string, identity Identity) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || !l.entries[i].Unmade() || identity.Instance == "" || l.entries[i].Instance != identity.Instance ||
		identity.Person == "" || l.entries[i].Person != identity.Person {
		return Entry{}, ErrInstanceTaken
	}
	former := l.entries[i]
	e := entryOf(identity)
	e.ID, e.Index, e.Defining = former.ID, former.Index, former.Defining
	// Made again from its image already here, without its catalog: the date
	// of the one that gave this very image stays (ARCHITECTURE.md 12.9).
	if e.Image == former.Image && e.Publisher == former.Publisher && e.PublisherIslet == former.PublisherIslet {
		e.CatalogGenerated = max(e.CatalogGenerated, former.CatalogGenerated)
	}
	if !e.valid() {
		return Entry{}, errors.New("invalid islet identity")
	}
	l.entries[i] = e
	if err := l.save(); err != nil {
		l.entries[i] = former
		return Entry{}, err
	}
	return e, nil
}

// entryOf is the entry of an islet added for identity, without its
// identifier and its index.
func entryOf(identity Identity) Entry {
	return Entry{Islet: true, Publisher: identity.Publisher, PublisherKey: identity.PublisherKey, PublisherIslet: identity.Islet, Instance: identity.Instance,
		Version: identity.Version, Tag: identity.Tag, CatalogGenerated: max(identity.CatalogGenerated, 0), Ephemeral: identity.Ephemeral, Backups: identity.Backups, Limits: identity.Limits, Fresh: true, Image: identity.Image, Parent: identity.Parent, System: identity.System, Architecture: identity.Architecture, Person: identity.Person, Imposed: identity.Imposed && identity.Instance != ""}
}

// valid tells whether e may be recorded as an islet added.
func (e Entry) valid() bool {
	return !(e.Architecture != "" && !isletarch.Valid(e.System, e.Architecture) || !e.validIdentity() || e.CatalogGenerated != 0 && e.Publisher == "" || e.Person == "" || e.System != "" && e.System != "linux" && e.System != "windows")
}
