package admin

import (
	"errors"
	"fmt"
	"log"
	"maps"
	"regexp"
	"strings"
)

// The floors of the other files of the security state (ARCHITECTURE.md
// 6.0.1, « Protection contre le retour arrière »): the revisions and counts
// each of them reached, kept in the file the counter of the TPM protects,
// so that each change makes that counter go up and an older copy of one of
// them, or of the whole disk, is told. A file tells its facts, numbers by
// name, in a group of its own.
//
// Its owner writes in this order, a cut anywhere leaving no fact below its
// floor: Lower for what rightly goes down, then the file, durable, then
// Raise. A floor missing, of a file never told before, compares to nothing.
// Without a counter there is nothing to hold a floor: none is kept.

// ErrOlder tells a file older than what the computer had reached.
var ErrOlder = errors.New("security state older than the counter of the TPM allows")

const maxFloors = 2048

var floorPattern = regexp.MustCompile(`^[a-z]+/[a-z0-9/]{1,56}$`)

func validFloors(floors map[string]uint64) bool {
	if len(floors) > maxFloors {
		return false
	}
	for name, n := range floors {
		if n == 0 || !floorPattern.MatchString(name) {
			return false
		}
	}
	return true
}

// Protect compares the facts of group, just read from the disk, to their
// floors, then raises these: a cut may have come before. One below its floor
// closes the administration and the vaults, as an older state of the
// administrator does. Not lasting, the file read may still be lost to the
// one before: nothing is raised.
func (a *Admin) Protect(group string, facts map[string]uint64, lasting bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.counter == nil {
		return nil
	}
	if a.blocked {
		return ErrUnavailable
	}
	for name, floor := range a.floors {
		if fact, ok := strings.CutPrefix(name, group+"/"); ok && facts[fact] < floor {
			a.close()
			return fmt.Errorf("%w: %s at %d, %d reached", ErrOlder, name, facts[fact], floor)
		}
	}
	if lasting {
		a.raise(group, facts)
	}
	return nil
}

// Lower lowers the floors of group that the change from from to to brings
// down, before it is written. Refused, the change must not take place: the
// next start would take it for an older state.
func (a *Admin) Lower(group string, from, to map[string]uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.counter == nil && !a.counted {
		return nil
	}
	if a.blocked {
		// The floors may not be known.
		for name, n := range from {
			if to[name] < n {
				return ErrUnavailable
			}
		}
		return nil
	}
	// Those held back too: released after a write not known to last, they
	// would be above what the disk holds.
	for name, n := range a.held[group] {
		a.held[group][name] = min(n, to[name])
	}
	next := maps.Clone(a.floors)
	for name, floor := range a.floors {
		fact, ok := strings.CutPrefix(name, group+"/")
		if !ok || to[fact] >= floor {
			continue
		}
		if to[fact] == 0 {
			delete(next, name)
		} else {
			next[name] = to[fact]
		}
	}
	if maps.Equal(next, a.floors) {
		return nil
	}
	a.floors = next
	return a.save()
}

// Raise raises the floors of group to facts, once durable on the disk: told
// sooner, a cut would leave the computer closed. A failure closes the
// administration and the vaults until the next start, which raises them.
func (a *Admin) Raise(group string, facts map[string]uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.counter != nil && !a.blocked {
		a.raise(group, facts)
	}
}

func (a *Admin) raise(group string, facts map[string]uint64) {
	if a.held != nil {
		a.held[group] = maps.Clone(facts)
		return
	}
	next := maps.Clone(a.floors)
	if next == nil {
		next = map[string]uint64{}
	}
	for name, n := range facts {
		if name = group + "/" + name; n > next[name] {
			next[name] = n
		}
	}
	if maps.Equal(next, a.floors) {
		return
	}
	if !validFloors(next) {
		// Written, it would close the computer for good.
		log.Printf("administrator: floors of %s not kept, invalid or too many", group)
		return
	}
	a.floors = next
	if err := a.save(); err != nil {
		log.Printf("administrator: floors of %s not raised, closed until the next start: %v", group, err)
	}
}

// HoldFloors keeps the floors from being raised until ReleaseFloors: while
// this version of the system is on trial, or files a return put aside may
// still come back (ARCHITECTURE.md 13.3). The version before must read the
// file of the administrator as it left it, and find its files not older
// than their floors.
func (a *Admin) HoldFloors() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.held == nil {
		a.held = map[string]map[string]uint64{}
	}
}

// ReleaseFloors raises the floors held back.
func (a *Admin) ReleaseFloors() {
	a.mu.Lock()
	defer a.mu.Unlock()
	held := a.held
	a.held = nil
	if a.counter == nil {
		return
	}
	for group, facts := range held {
		if a.blocked {
			return
		}
		a.raise(group, facts)
	}
}
