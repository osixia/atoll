package policy

import (
	"fmt"
	"slices"
)

// The delays of the lock (ARCHITECTURE.md 11.1.3, « Délais du verrouillage,
// habituels et en lieu public »): each the policy of the person's, with a
// usual value and one for a public place, proposed or imposed, never the
// computer's; osixia-atoll-agent keeps the person's choice and applies them.

// LockDelay names a delay of the lock, as the policy names it.
type LockDelay string

const (
	// DelayLid is the minutes the lid stays closed before the computer
	// locks, 0 at once.
	DelayLid LockDelay = "lidLock"
	// DelayIdle is the minutes without a key nor a click before it locks.
	DelayIdle LockDelay = "idleLock"
	// DelayOff is the minutes it stays locked before it closes the islets
	// and turns off.
	DelayOff LockDelay = "lockOff"
	// DelayAwake is the longest « Rester allumé » lasts, 0 forbidden.
	DelayAwake LockDelay = "stayAwake"
)

// LockDelays are the delays of the lock, in the order the page Énergie
// shows them.
var LockDelays = []LockDelay{DelayLid, DelayIdle, DelayOff, DelayAwake}

type lockDelaySpec struct {
	choices       []int
	usual, public int
}

var lockDelaySpecs = map[LockDelay]lockDelaySpec{
	DelayLid:   {choices: []int{0, 1, 2, 5}, usual: 2, public: 0},
	DelayIdle:  {choices: []int{2, 5, 10, 15, 30, 60}, usual: 10, public: 2},
	DelayOff:   {choices: []int{15, 30, 60, 180, 480}, usual: 180, public: 15},
	DelayAwake: {choices: []int{0, 30, 60, 120}, usual: 120, public: 0},
}

// Known tells a delay of LockDelays.
func (d LockDelay) Known() bool { _, ok := lockDelaySpecs[d]; return ok }

// Choices are the minutes offered for d.
func (d LockDelay) Choices() []int { return lockDelaySpecs[d].choices }

// Valid tells minutes offered for d.
func (d LockDelay) Valid(minutes int) bool {
	return slices.Contains(lockDelaySpecs[d].choices, minutes)
}

// Default is the value of d without policy nor choice, usual or for a
// public place.
func (d LockDelay) Default(public bool) int {
	if public {
		return lockDelaySpecs[d].public
	}
	return lockDelaySpecs[d].usual
}

// Key is the name of the setting of d in the policy, its variant for a
// public place ending in Public.
func (d LockDelay) Key(public bool) string {
	if public {
		return string(d) + "Public"
	}
	return string(d)
}

// LockDelayOf finds the delay and its variant of a key of the policy.
func LockDelayOf(key string) (LockDelay, bool, bool) {
	for _, d := range LockDelays {
		switch key {
		case d.Key(false):
			return d, false, true
		case d.Key(true):
			return d, true, true
		}
	}
	return "", false, false
}

// LockDelaySetting is the setting of d in p, usual or for a public place;
// nil for a delay unknown.
func (p *Policy) LockDelaySetting(d LockDelay, public bool) **Setting[int] {
	switch {
	case d == DelayLid && !public:
		return &p.LidLock
	case d == DelayLid:
		return &p.LidLockPublic
	case d == DelayIdle && !public:
		return &p.IdleLock
	case d == DelayIdle:
		return &p.IdleLockPublic
	case d == DelayOff && !public:
		return &p.LockOff
	case d == DelayOff:
		return &p.LockOffPublic
	case d == DelayAwake && !public:
		return &p.StayAwake
	case d == DelayAwake:
		return &p.StayAwakePublic
	}
	return nil
}

// LockDelayValue is a value of a delay as it applies: Minutes, and Most the
// longest the policy lets the person choose when Limited.
type LockDelayValue struct {
	Minutes int
	Most    int
	Limited bool
}

// ResolveLockDelay is the value of d that applies, usual or for a public
// place, from given, the policy of the person folded (Normalized), and
// chosen, their choice when chose: proposed, the policy until they choose;
// imposed, the longest they may choose, which applies when they chose none
// or a longer one. A choice not offered counts as none.
func ResolveLockDelay(d LockDelay, public bool, given *Setting[int], chosen int, chose bool) LockDelayValue {
	if chose && !d.Valid(chosen) {
		chose = false
	}
	switch {
	case given != nil && given.Imposed:
		if !chose || chosen > given.Value {
			return LockDelayValue{Minutes: given.Value, Most: given.Value, Limited: true}
		}
		return LockDelayValue{Minutes: chosen, Most: given.Value, Limited: true}
	case chose:
		return LockDelayValue{Minutes: chosen}
	case given != nil:
		return LockDelayValue{Minutes: given.Value}
	}
	return LockDelayValue{Minutes: d.Default(public)}
}

// The places the policy puts the person in a public place by
// (ARCHITECTURE.md 11.1.3, « Lieu public »): never, its value without a
// policy; away from the network of the organisation, while no private
// network proves the presence there; always. The person may always go
// there by herself.
const (
	PublicNever   = "never"
	PublicOffsite = "offsite"
	PublicAlways  = "always"
)

// PublicPlaces are the values of PublicPlace, never first.
var PublicPlaces = []string{PublicNever, PublicOffsite, PublicAlways}

func (p Policy) PublicModeLocked() bool {
	return Imposed(p.PublicPlace, p.Imposed) || p.Locked["publicPlace"] != ""
}

// PublicMode resolves the personal choice unless the policy imposes one.
func (p Policy) PublicMode(choice string) string {
	if !p.PublicModeLocked() && slices.Contains(PublicPlaces, choice) {
		return choice
	}
	if p.PublicPlace != nil {
		return p.PublicPlace.Value
	}
	return PublicNever
}

func (p Policy) validateLockOff() error {
	for _, d := range LockDelays {
		for _, public := range []bool{false, true} {
			if s := *p.LockDelaySetting(d, public); s != nil && !d.Valid(s.Value) {
				return fmt.Errorf("délai du verrouillage invalide : %s", d.Key(public))
			}
		}
	}
	if p.PublicPlace != nil && !slices.Contains(PublicPlaces, p.PublicPlace.Value) {
		return fmt.Errorf("lieu public invalide : %q", p.PublicPlace.Value)
	}
	return nil
}
