package main

import (
	"errors"
	"log"
	"os"
	"slices"
	"sync"

	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

// lockDelays keeps the choices of the person for the lock (ARCHITECTURE.md
// 11.1.3, « Délais du verrouillage, habituels et en lieu public »): each
// delay, usual and for a public place, within their policy, which proposes
// one or imposes the longest; and whether they went to a public place. In
// the folder of osixia-atoll-agent in their space; osixia-atoll-agent alone reads it.
type lockDelays struct {
	mu sync.Mutex
	// files is the folder of osixia-atoll-agent in the space of the person open,
	// Closed before it opens.
	files        personaldir.Files
	chosen       map[delayKey]int
	publicChosen bool
	publicMode   string
	// given is the policy that applies; nil without.
	given func() policy.Policy
}

type delayKey struct {
	delay  policy.LockDelay
	public bool
}

// lockDelaysFile keeps the choices of the person in the folder of
// osixia-atoll-agent.
const lockDelaysFile = "lock-delays.pb"

func newLockDelays() *lockDelays {
	return &lockDelays{files: personaldir.Closed{}, chosen: map[delayKey]int{}}
}

var (
	errLockOffChoice = errors.New("Ce délai n’est pas proposé.")
	errLockOffMost   = errors.New("Ce délai est plus long que celui fixé par l’administrateur.")
)

// read reads the choices of the person; missing, none; not valid, each
// choice not valid is none: the folder is theirs to change, and the policy
// bounds it anyway.
func (o *lockDelays) read(files personaldir.Files) (map[delayKey]int, bool, string) {
	chosen := map[delayKey]int{}
	data, err := files.Read(lockDelaysFile, 4<<10)
	if errors.Is(err, os.ErrNotExist) {
		return chosen, false, ""
	}
	var choices agentv1.LockChoices
	if err == nil {
		err = strict.Unmarshal(data, &choices)
	}
	if err != nil {
		log.Printf("delays of the lock of the person not read: %v", err)
		return chosen, false, ""
	}
	for _, c := range choices.Delays {
		d := policy.LockDelay(c.Name)
		if d.Valid(int(c.Minutes)) {
			chosen[delayKey{d, c.Public}] = int(c.Minutes)
		}
	}
	if !slices.Contains(policy.PublicPlaces, choices.PublicMode) {
		choices.PublicMode = ""
	}
	return chosen, choices.PublicPlace, choices.PublicMode
}

// reload takes the choices of the space now open, or none.
func (o *lockDelays) reload(files personaldir.Files) {
	chosen, public, mode := o.read(files)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.files, o.chosen, o.publicChosen, o.publicMode = files, chosen, public, mode
}

func (o *lockDelays) policy() policy.Policy {
	if o.given == nil {
		return policy.Policy{}
	}
	return o.given().Normalized()
}

// Until the personal space opens, the default is not a change to an
// existing lock. An imposed limit still applies without the space.
func (o *lockDelays) offKnown() bool {
	o.mu.Lock()
	_, closed := o.files.(personaldir.Closed)
	o.mu.Unlock()
	if !closed {
		return true
	}
	off := o.policy().LockOff
	return off != nil && off.Imposed
}

// Value is the value of d, usual or for a public place, as the person has
// it within their policy.
func (o *lockDelays) Value(d policy.LockDelay, public bool) policy.LockDelayValue {
	p := o.policy()
	o.mu.Lock()
	chosen, chose := o.chosen[delayKey{d, public}]
	o.mu.Unlock()
	return policy.ResolveLockDelay(d, public, *p.LockDelaySetting(d, public), chosen, chose)
}

// Applied is the minutes of d that apply: in a public place, the shorter of
// its two values.
func (o *lockDelays) Applied(d policy.LockDelay, public bool) int {
	usual := o.Value(d, false).Minutes
	if public {
		return min(usual, o.Value(d, true).Minutes)
	}
	return usual
}

// Set keeps the choice of the person for d: one of the delays offered, no
// longer than the ceiling of their policy.
func (o *lockDelays) Set(d policy.LockDelay, public bool, minutes int) error {
	if !d.Valid(minutes) {
		return errLockOffChoice
	}
	if v := o.Value(d, public); v.Limited && minutes > v.Most {
		return lockedRefusal(errLockOffMost, policy.SetBy(o.policy().Locked, d.Key(public)), "Ce délai est plus long que celui fixé")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	key := delayKey{d, public}
	if before, ok := o.chosen[key]; ok && before == minutes {
		return nil
	}
	chosen := make(map[delayKey]int, len(o.chosen)+1)
	for k, v := range o.chosen {
		chosen[k] = v
	}
	chosen[key] = minutes
	if err := o.save(chosen, o.publicChosen, o.publicMode); err != nil {
		return err
	}
	o.chosen = chosen
	return nil
}

// PublicChoices keeps manual activation independent of automatic activation.
func (o *lockDelays) PublicChoices() (bool, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.publicChosen, o.publicMode
}

func (o *lockDelays) SetPublicMode(mode string) error {
	if !slices.Contains(policy.PublicPlaces, mode) {
		return errors.New("Ce choix n’est pas proposé.")
	}
	p := o.policy()
	if p.PublicModeLocked() {
		return lockedRefusal(errPublicForced, policy.SetBy(p.Locked, "publicPlace"), "Le lieu public est fixé")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.save(o.chosen, o.publicChosen, mode); err != nil {
		return err
	}
	o.publicMode = mode
	return nil
}

// SetPublic keeps whether the person goes to a public place.
func (o *lockDelays) SetPublic(on bool) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if on == o.publicChosen {
		return nil
	}
	if err := o.save(o.chosen, on, o.publicMode); err != nil {
		return err
	}
	o.publicChosen = on
	return nil
}

// save writes the choices, in the order of policy.LockDelays. The caller
// holds mu.
func (o *lockDelays) save(chosen map[delayKey]int, public bool, mode string) error {
	choices := &agentv1.LockChoices{PublicPlace: public, PublicMode: mode}
	for _, d := range policy.LockDelays {
		for _, p := range []bool{false, true} {
			if minutes, ok := chosen[delayKey{d, p}]; ok {
				choices.Delays = append(choices.Delays, &agentv1.LockChoices_Delay{Name: string(d), Public: p, Minutes: uint32(minutes)})
			}
		}
	}
	data, err := proto.Marshal(choices)
	if err != nil {
		return err
	}
	return o.files.Write(lockDelaysFile, data)
}
