package envlist

import (
	"errors"
	"slices"
)

// Who no longer imposes an islet, as the list keeps it: the administrator
// of the computer, or the MDM.
const (
	ByAdministrator = "administrator"
	ByOrganization  = "organization"
)

// An islet that came because the policy imposed it (Entry.Imposed) leaves
// with its files when a new policy no longer imposes it and closes the
// addition and the removal of islets (ARCHITECTURE.md 8.5). The list keeps
// what is still to erase, across a cut and a vault closed (Entry.Withdraw),
// then what was erased until its person has seen it.

// maxWithdrawn bounds the erased islets kept for their people to see; the
// oldest goes first.
const maxWithdrawn = 128

// Withdrawn is an islet erased by the policy, that its person has not seen
// yet: SetBy, who no longer imposes it (ByAdministrator, ByOrganization).
type Withdrawn struct {
	ID     string `json:"id"`
	Person string `json:"person"`
	SetBy  string `json:"setBy"`
}

func validSetBy(by string) bool {
	return by == ByAdministrator || by == ByOrganization
}

func checkWithdrawn(entries []Entry, withdrawn []Withdrawn) error {
	for _, e := range entries {
		if e.Imposed && (!e.Islet || e.Person == "" || e.Instance == "") || e.Withdraw != "" && (!e.Imposed || !validSetBy(e.Withdraw)) {
			return errors.New("environment list: invalid entry")
		}
	}
	if len(withdrawn) > maxWithdrawn {
		return errors.New("environment list: too many islets withdrawn")
	}
	for _, w := range withdrawn {
		if !validID.MatchString(w.ID) || !validPerson(w.Person) || !validSetBy(w.SetBy) {
			return errors.New("environment list: invalid islet withdrawn")
		}
	}
	return nil
}

// Lift records, before the policy that no longer imposes them is written,
// the islets of person that it withdraws, by setBy, and those it leaves to
// her, no longer imposed for good. Only islets that came with the policy
// are concerned, any other is left as it is. undo puts everything back when
// that policy could not be written.
func (l *List) Lift(person, setBy string, withdraw, keep []string) (undo func(), err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !validPerson(person) || !validSetBy(setBy) {
		return nil, errors.New("invalid withdrawal")
	}
	before := slices.Clone(l.entries)
	former := map[string]Entry{}
	for i, e := range l.entries {
		if !e.Islet || !e.Imposed || e.Person != person {
			continue
		}
		switch {
		case slices.Contains(withdraw, e.ID):
			l.entries[i].Withdraw = setBy
		case slices.Contains(keep, e.ID):
			l.entries[i].Imposed, l.entries[i].Withdraw = false, ""
		default:
			continue
		}
		former[e.ID] = e
	}
	if len(former) == 0 {
		return func() {}, nil
	}
	if err := l.save(); err != nil {
		l.entries = before
		return nil, err
	}
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		for i, e := range l.entries {
			if f, ok := former[e.ID]; ok && e.Person == f.Person {
				l.entries[i].Imposed, l.entries[i].Withdraw = f.Imposed, f.Withdraw
			}
		}
		// Left on the disk, it is settled when it is about to be erased:
		// the policy in force still imposes the islet.
		_ = l.save()
	}, nil
}

// KeepWithdrawn no longer withdraws the islet id: imposed tells whether the
// policy imposes it again, otherwise it is its person's from now on.
func (l *List) KeepWithdrawn(id string, imposed bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || l.entries[i].Withdraw == "" {
		return nil
	}
	before := l.entries[i]
	l.entries[i].Withdraw, l.entries[i].Imposed = "", imposed
	if err := l.save(); err != nil {
		l.entries[i] = before
		return err
	}
	return nil
}

// Withdrawing tells whether the islet id is to be erased: it never opens
// again.
func (l *List) Withdrawing(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	return i >= 0 && l.entries[i].Withdraw != ""
}

// RemoveWithdrawn is Remove for an islet the policy withdrew: in the same
// write, what its person is told.
func (l *List) RemoveWithdrawn(id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := l.find(id)
	if i < 0 || !l.entries[i].Islet || l.entries[i].Withdraw == "" {
		return errors.New("unknown islet")
	}
	entries, withdrawn := slices.Clone(l.entries), slices.Clone(l.withdrawn)
	e := l.entries[i]
	l.withdrawn = append(l.withdrawn, Withdrawn{ID: e.ID, Person: e.Person, SetBy: e.Withdraw})
	if extra := len(l.withdrawn) - maxWithdrawn; extra > 0 {
		l.withdrawn = slices.Delete(l.withdrawn, 0, extra)
	}
	l.entries = slices.Delete(l.entries, i, i+1)
	if err := l.save(); err != nil {
		l.entries, l.withdrawn = entries, withdrawn
		return err
	}
	return nil
}

// Withdrawn are the islets of person erased by the policy that she has not
// seen yet.
func (l *List) Withdrawn(person string) []Withdrawn {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(l.withdrawn), func(w Withdrawn) bool { return w.Person != person })
}

// WithdrawnSeen forgets the islet id erased, its person having seen it.
func (l *List) WithdrawnSeen(id, person string) error {
	return l.forgetWithdrawn(func(w Withdrawn) bool { return w.ID == id && w.Person == person })
}

// ForgetWithdrawn forgets the islets erased of person, removed from this
// computer.
func (l *List) ForgetWithdrawn(person string) error {
	return l.forgetWithdrawn(func(w Withdrawn) bool { return w.Person == person })
}

func (l *List) forgetWithdrawn(drop func(Withdrawn) bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !slices.ContainsFunc(l.withdrawn, drop) {
		return nil
	}
	before := slices.Clone(l.withdrawn)
	l.withdrawn = slices.DeleteFunc(l.withdrawn, drop)
	if err := l.save(); err != nil {
		l.withdrawn = before
		return err
	}
	return nil
}
