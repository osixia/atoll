// Package holders decides who holds each function of the computer that reads
// what comes from outside: the computer itself, or its system VM
// (ARCHITECTURE.md 11.6.5). One path for the added session and our ISO: only
// the starting point differs. osixia-atoll-agent alone decides; the interface only
// proposes and passes on the confirmation of the person.
//
// A change is a trial: applied, verified by the Applier, then kept only once
// the person confirms it within TrialDuration; otherwise, and on any error,
// the function goes back to its former holder. Only confirmed holders are
// kept: a trial interrupted by a stop of osixia-atoll-agent is forgotten, so the next
// start applies the former holder again.
package holders

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strictjson"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// Function is what a system VM may hold instead of the computer. The
// private networks and the filtering of the islets are none: the VPN VM and
// the firewall VM always hold them (ARCHITECTURE.md 11.6.5).
type Function string

const (
	// Network cards, Wi-Fi and Ethernet: the network VM.
	Network Function = "network"
	// Bluetooth adapter and stack: the Bluetooth VM.
	Bluetooth Function = "bluetooth"
	// USB controllers: the USB VM.
	USB Function = "usb"
)

// Functions in the order they are proposed, the safest first; it is also an
// order in which every function comes after those its VM needs.
var Functions = []Function{Network, USB, Bluetooth}

// retired are functions a holders file of a former version may still name,
// now always held by their VM: ignored.
var retired = []Function{"tunnels", "filtering"}

// Group is a set of functions changed together, by one switch of the page
// Protection, and imposed together by the policy (policy.ProtectionGroups).
type Group string

const (
	// Wi-Fi and cable.
	NetworkGroup Group = "network"
	// USB devices, Bluetooth.
	DevicesGroup Group = "devices"
)

// Groups are the functions of each group, in the order of Functions. No
// function of a group needs the VM of another group.
var Groups = map[Group][]Function{
	NetworkGroup: {Network},
	DevicesGroup: {USB, Bluetooth},
}

// needs lists, for each function, the functions whose VM its own VM needs
// (cmd/osixia-atoll-agent/main.go): the Bluetooth VM gets its adapter from
// the USB VM.
var needs = map[Function][]Function{
	Bluetooth: {USB},
}

// protectionOf names a needed function for the person.
var protectionOf = map[Function]string{
	Network: "du réseau",
	USB:     "de l’USB",
}

// Holder is who holds a function.
type Holder string

const (
	Computer Holder = "computer"
	VM       Holder = "vm"
)

// Mode is the way Osixia Atoll is installed: it sets the starting point.
type Mode int

const (
	// Session added to an existing Linux: the computer holds everything at
	// first, and only while the Osixia Atoll session is open may a VM hold
	// a function.
	Session Mode = iota
	// Our ISO: the VMs hold everything, imposed (ARCHITECTURE.md 11.6.5):
	// no function goes to the computer, by the administrator, the
	// configuration of the computer nor osixia-atoll recover.
	ISO
)

// TrialDuration is how long a change waits for its confirmation, as the
// layout of the screens (ARCHITECTURE.md 10.2): long enough for whoever
// answers slowly or with the keyboard, short enough that a lost keyboard
// and mouse come back without anyone (30 s since the 19th of November 2026,
// 15 s before).
const TrialDuration = 30 * time.Second

// Abilities tells who can hold a function on this computer now, from the
// checks of osixia-atoll-agent on the computer itself, never from what a VM says.
type Abilities struct {
	VM       bool
	Computer bool
	// Why the VM cannot hold it, in words for the person; empty otherwise.
	WhyNotVM string
	// The USB alone: the kinds of the devices plugged where the computer
	// keeps its sockets, and why it keeps them (devhardware.USBShared,
	// USBDisk, USBInventory).
	Unprotected    []string
	UnprotectedWhy int
}

// Applier gives a function to a holder: starts or stops the VM, joins its
// links, and returns once the holder has really taken it (driver bound,
// card seen), or an error. It is called with no lock of Holders held, one
// call at a time.
type Applier interface {
	Apply(ctx context.Context, f Function, to Holder) error
}

var (
	ErrBusy        = errors.New("Un changement est déjà en cours.")
	ErrUnknown     = errors.New("Fonction inconnue.")
	ErrSame        = errors.New("C’est déjà le cas.")
	ErrLocked      = errors.New("Réglé par l’administrateur.")
	ErrClosed      = errors.New("Possible seulement dans la session Osixia Atoll.")
	ErrNoTrial     = errors.New("Aucun changement n’attend de confirmation.")
	ErrComputerCan = errors.New("Cet ordinateur ne peut pas s’en charger lui-même.")
)

// Trial is a change waiting for its confirmation.
type Trial struct {
	Function Function
	From, To Holder
	Until    time.Time
}

// State is what the interface shows of a function.
type State struct {
	Function  Function
	Holder    Holder
	Abilities Abilities
	// Locked: the policy imposes the VM.
	Locked bool
	// Trial of this function, nil without one.
	Trial *Trial
	// Failure tells why its last trial failed, empty otherwise.
	Failure string
	// Pending: a chain still has to change it, after the step under way.
	Pending bool
}

// Holders decides who holds each function.
type Holders struct {
	path      string
	mode      Mode
	apply     Applier
	abilities func(Function) Abilities
	now       func() time.Time

	// change serializes the changes, which call the Applier without mu.
	change sync.Mutex

	mu        sync.Mutex
	confirmed map[Function]Holder
	// locked is the holder the policy imposes for each function, none
	// where it is free.
	locked map[Function]Holder
	// lockedBy is who imposes them (SetLockedBy), said by their refusals.
	lockedBy string
	// defaults are what the policy of the person proposes (SetDefault).
	defaults map[Function]Holder
	// givenBack: osixia-atoll recover gave everything back (file.Back).
	givenBack bool
	// failure tells why the last trial of a function failed, for the
	// person, until the next one.
	failure     map[Function]string
	current     map[Function]Holder
	sessionOpen bool
	// opened tells that a vault is open (SetOpened): on our ISO, the choices
	// of the administrator apply then only, everything apart before
	// (ARCHITECTURE.md 2.1, « Avant l’ouverture d’un coffre »).
	opened bool
	trial  *Trial
	// rest is what a chain does once the step waiting for its confirmation is
	// kept; pending, the functions it still has to change.
	rest    *rest
	pending map[Function]bool
	// done are the steps of the chain of the trial kept before it, undone
	// with it when it is not confirmed: the Bluetooth VM stopped to give the
	// USB devices back to the computer starts again with the USB VM.
	done []done
}

// done is a step of a chain kept at once, and what it changed.
type done struct {
	f         Function
	from      Holder
	confirmed Holder // "" when none was kept
}

type file struct {
	Version   int                 `json:"version"`
	Confirmed map[Function]Holder `json:"confirmed,omitempty"`
	// Back: osixia-atoll recover gave everything back to the computer,
	// which the choice of a person does not undo until they change their
	// protection again (GiveAllBack).
	Back bool `json:"back,omitempty"`
}

const version = 1

// maxFile bounds the file of the confirmed holders.
const maxFile = 4096

// Open reads the confirmed holders from path. current tells who holds each
// function at the start, as the computer was found. Without a file, the
// functions a VM holds at the start count as confirmed: an installation of
// before keeps the VMs it was given (agent.env), the others have the
// starting point of mode.
func Open(path string, mode Mode, apply Applier, abilities func(Function) Abilities, current map[Function]Holder) (*Holders, error) {
	if mode == ISO {
		// Never proposed: the computer holds nothing on our ISO.
		of := abilities
		abilities = func(f Function) Abilities {
			a := of(f)
			a.Computer = false
			return a
		}
	}
	h := &Holders{path: path, mode: mode, apply: apply, abilities: abilities, now: time.Now,
		confirmed: map[Function]Holder{}, locked: map[Function]Holder{}, defaults: map[Function]Holder{}, failure: map[Function]string{}, pending: map[Function]bool{}, current: map[Function]Holder{}}
	for _, f := range Functions {
		h.current[f] = Computer
		if c, ok := current[f]; ok && valid(c) {
			h.current[f] = c
		}
	}
	data, err := readSmall(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		for _, f := range Functions {
			if h.current[f] == VM {
				h.confirmed[f] = VM
			}
		}
		return h, nil
	case err != nil:
		return nil, err
	}
	var f file
	if err := strictjson.Unmarshal(data, &f); err != nil || f.Version != version {
		return nil, errors.New("holders file: invalid")
	}
	for fn, holder := range f.Confirmed {
		if slices.Contains(retired, fn) {
			continue
		}
		if !slices.Contains(Functions, fn) || !valid(holder) {
			return nil, errors.New("holders file: invalid")
		}
		h.confirmed[fn] = holder
	}
	h.givenBack = f.Back
	return h, nil
}

// SetDefault makes the policy of the person propose holder for f, its VM
// or the computer, or none with "": what holds f when the person has not
// chosen. Applied at the next Reconcile.
func (h *Holders) SetDefault(f Function, holder Holder) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if holder == "" {
		delete(h.defaults, f)
		return
	}
	h.defaults[f] = holder
}

func valid(h Holder) bool { return h == Computer || h == VM }

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFile {
		return nil, errors.New("holders file: invalid")
	}
	data := make([]byte, info.Size())
	if _, err := f.ReadAt(data, 0); err != nil && info.Size() > 0 {
		return nil, err
	}
	return data, nil
}

// Lock makes the policy impose holder for f, its VM or the computer, or
// lifts it with "". Applied at the next Reconcile.
func (h *Holders) Lock(f Function, holder Holder) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if holder == "" {
		delete(h.locked, f)
		return
	}
	h.locked[f] = holder
	if t := h.trial; t != nil && h.imposed(t.Function) != "" && h.imposed(t.Function) != t.To {
		h.trial = nil
		h.rest = nil
		h.done = nil
		clear(h.pending)
	}
}

// SetLockedBy tells who imposes what Lock sets (policy.SetBy): the
// administrator, or the organisation for a lock of its MDM.
func (h *Holders) SetLockedBy(by string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lockedBy = by
}

// errLocked is ErrLocked, said by who imposes (ARCHITECTURE.md 8.2). The
// caller holds mu.
func (h *Holders) errLocked() error {
	return policy.Refused(ErrLocked, h.lockedBy, "Réglé "+h.lockedBy+".")
}

// Locked tells the holder the policy imposes for f itself, "" for none.
func (h *Holders) Locked(f Function) Holder {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.locked[f]
}

// imposed tells the holder the policy imposes for f: its own, or the VM a
// function whose VM is imposed needs; "" for none. The computer imposed on
// a computer that cannot hold f (our ISO) is not: f stays with its VM. The
// caller holds mu.
func (h *Holders) imposed(f Function) Holder {
	switch h.locked[f] {
	case VM:
		return VM
	case Computer:
		if h.abilities(f).Computer {
			return Computer
		}
	}
	for _, g := range Functions {
		if slices.Contains(needs[g], f) && h.imposed(g) == VM {
			return VM
		}
	}
	return ""
}

// wanted is who should hold f now. The caller holds mu.
func (h *Holders) wanted(f Function) Holder {
	if h.mode == Session && !h.sessionOpen {
		return Computer
	}
	// Our ISO imposes its VMs, whatever was confirmed before.
	if h.mode == ISO {
		return VM
	}
	if imposed := h.imposed(f); imposed != "" {
		return imposed
	}
	if t := h.trial; t != nil && t.Function == f {
		return t.To
	}
	var w Holder
	switch {
	case h.mode == Session && !h.sessionOpen:
		return Computer
	case h.imposed(f) != "":
		w = h.imposed(f)
	case h.mode == ISO && !h.opened && !h.givenBack:
		w = VM
	case h.confirmed[f] != "":
		w = h.confirmed[f]
	case h.defaults[f] != "":
		w = h.defaults[f]
	case h.mode == ISO:
		w = VM
	default:
		w = Computer
	}
	// A VM whose needed VM is not wanted cannot run: the function waits on
	// the computer.
	if w == VM {
		for _, n := range needs[f] {
			if h.wanted(n) != VM {
				return Computer
			}
		}
	}
	return w
}

// Holder tells who holds f now.
func (h *Holders) Holder(f Function) Holder {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.current[f]
}

// States tells the interface who holds each function.
func (h *Holders) States() []State {
	h.mu.Lock()
	defer h.mu.Unlock()
	var list []State
	for _, f := range Functions {
		ab := h.abilities(f)
		// Not proposed when a VM it needs cannot run: the Bluetooth VM
		// gets its adapter from the USB VM.
		for _, n := range needs[f] {
			if ab.VM && !h.abilities(n).VM {
				ab.VM, ab.WhyNotVM = false, "Elle passe par la protection "+protectionOf[n]+", impossible sur cet ordinateur."
			}
		}
		s := State{Function: f, Holder: h.current[f], Abilities: ab, Locked: h.imposed(f) != "", Failure: h.failure[f], Pending: h.pending[f]}
		if t := h.trial; t != nil && t.Function == f {
			trial := *t
			s.Trial = &trial
		}
		list = append(list, s)
	}
	return list
}

// Try starts the trial of f with to: applied, then waiting TrialDuration for
// Confirm. An error of the Applier gives f back to its former holder.
func (h *Holders) Try(ctx context.Context, f Function, to Holder) error {
	apply, err := h.Start(f, to)
	if err != nil {
		return err
	}
	return apply(ctx)
}

// Start checks at once that f may go to to, and marks its trial as
// changing; apply, which may take a minute, applies it. The caller runs
// apply, in the background for the interface, which follows the trial in
// States, and its failure in Failure.
func (h *Holders) Start(f Function, to Holder) (apply func(context.Context) error, err error) {
	if !slices.Contains(Functions, f) || !valid(to) {
		return nil, ErrUnknown
	}
	return h.start(func() (Function, []Function, error) {
		steps, err := h.chain(f, to)
		return f, steps, err
	}, to)
}

// StartGroup is Start for a whole group (one action per intention): toward
// the VMs, every function of g this computer can isolate, with the chain of
// the most complete one possible; toward the computer, all of them. Nothing
// to do, ErrSame; nothing possible, why the most basic cannot.
func (h *Holders) StartGroup(g Group, to Holder) (apply func(context.Context) error, err error) {
	functions, ok := Groups[g]
	if !ok || !valid(to) {
		return nil, ErrUnknown
	}
	return h.start(func() (Function, []Function, error) {
		if to == Computer {
			// The first held by its VM: its chain gives back first those
			// that need it, all in g.
			for _, f := range functions {
				if h.current[f] == VM {
					steps, err := h.chain(f, to)
					return f, steps, err
				}
			}
			return "", nil, ErrSame
		}
		err := ErrSame
		for _, f := range slices.Backward(functions) {
			if h.current[f] == VM {
				continue
			}
			steps, chainErr := h.chain(f, to)
			if chainErr == nil {
				return f, steps, nil
			}
			err = chainErr
		}
		return "", nil, err
	}, to)
}

// start begins the change that chain finds, the target and its steps,
// under mu.
func (h *Holders) start(chain func() (Function, []Function, error), to Holder) (apply func(context.Context) error, err error) {
	// Never waits: a change, or the session opening or closing, in
	// progress, the person is told so.
	if !h.change.TryLock() {
		return nil, ErrBusy
	}
	h.mu.Lock()
	f, steps, err := chain()
	if err == nil {
		h.trial = &Trial{Function: steps[0], From: h.current[steps[0]], To: to}
		delete(h.failure, f)
		h.rest = nil
		h.done = nil
		clear(h.pending)
		for _, g := range steps {
			h.pending[g] = true
		}
	}
	h.mu.Unlock()
	if err != nil {
		h.change.Unlock()
		return nil, err
	}
	return func(ctx context.Context) error {
		defer h.change.Unlock()
		return h.steps(ctx, f, steps, to)
	}, nil
}

// chain is what giving f to to takes, in order (one action per intention):
// toward the VMs, the functions whose VM its VM needs, then f; toward the
// computer, the functions whose VM needs its VM, then f. Each is checked
// first: nothing starts that could not finish. The caller holds mu.
func (h *Holders) chain(f Function, to Holder) ([]Function, error) {
	switch {
	case h.trial != nil:
		return nil, ErrBusy
	case h.mode == Session && !h.sessionOpen:
		return nil, ErrClosed
	case h.current[f] == to:
		return nil, ErrSame
	}
	var steps []Function
	if to == VM {
		for _, g := range Functions {
			if (g == f || neededBy(f)[g]) && h.current[g] != VM {
				steps = append(steps, g)
			}
		}
	} else {
		for _, g := range slices.Backward(Functions) {
			if (g == f || neededBy(g)[f]) && h.current[g] == VM {
				steps = append(steps, g)
			}
		}
	}
	for _, g := range steps {
		a := h.abilities(g)
		switch {
		case h.imposed(g) != "" && h.imposed(g) != to:
			return nil, h.errLocked()
		case to == Computer && !a.Computer:
			return nil, ErrComputerCan
		case to == VM && !a.VM && a.WhyNotVM != "":
			return nil, errors.New(a.WhyNotVM)
		case to == VM && !a.VM:
			return nil, errors.New("Cet ordinateur ne permet pas de renforcer cette protection.")
		}
	}
	return steps, nil
}

// neededBy is every function whose VM the VM of f needs, through the others.
func neededBy(f Function) map[Function]bool {
	all := map[Function]bool{}
	var add func(Function)
	add = func(g Function) {
		for _, n := range needs[g] {
			if !all[n] {
				all[n] = true
				add(n)
			}
		}
	}
	add(f)
	return all
}

// rest is what a chain still has to do once the step waiting for its
// confirmation is kept.
type rest struct {
	target Function
	steps  []Function
	to     Holder
}

// steps applies the chain toward to, step after step, each its trial: one
// that waits for its confirmation (the USB devices) holds the rest until
// Confirm. A failure stops the chain, told on target; the steps done stay,
// each whole on its own. The caller holds change.
func (h *Holders) steps(ctx context.Context, target Function, steps []Function, to Holder) error {
	defer func() {
		h.mu.Lock()
		if h.rest == nil {
			clear(h.pending)
		}
		h.mu.Unlock()
	}()
	for i, g := range steps {
		h.mu.Lock()
		if h.mode == Session && !h.sessionOpen {
			h.trial = nil
			h.rest = nil
			h.done = nil
			h.mu.Unlock()
			return ErrClosed
		}
		if imposed := h.imposed(g); imposed != "" && imposed != to {
			h.trial = nil
			h.rest = nil
			h.done = nil
			err := h.errLocked()
			h.mu.Unlock()
			return err
		}
		ab := h.abilities(g)
		if to == VM && !ab.VM || to == Computer && !ab.Computer {
			h.trial = nil
			h.rest = nil
			h.done = nil
			h.mu.Unlock()
			return ErrComputerCan
		}
		from := h.current[g]
		kept := h.confirmed[g]
		h.trial = &Trial{Function: g, From: from, To: to}
		h.mu.Unlock()
		if err := h.run(ctx, g, from, to); err != nil {
			h.mu.Lock()
			h.failure[target] = err.Error()
			h.done = nil
			h.mu.Unlock()
			return err
		}
		h.mu.Lock()
		delete(h.pending, g)
		waiting := h.trial != nil
		if waiting && i+1 < len(steps) {
			h.rest = &rest{target: target, steps: steps[i+1:], to: to}
		}
		if !waiting {
			h.done = append(h.done, done{f: g, from: from, confirmed: kept})
		}
		h.mu.Unlock()
		if waiting {
			return nil
		}
	}
	return nil
}

// run applies the trial of f from from to to. The caller holds change.
func (h *Holders) run(ctx context.Context, f Function, from, to Holder) error {
	if err := h.apply.Apply(ctx, f, to); err != nil {
		h.mu.Lock()
		h.trial = nil
		h.mu.Unlock()
		h.back(ctx, f, from)
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.current[f] = to
	if imposed := h.imposed(f); imposed != "" && imposed != to || h.mode == Session && !h.sessionOpen && to != Computer {
		h.trial = nil
		h.rest = nil
		h.done = nil
		h.mu.Unlock()
		h.back(ctx, f, from)
		h.mu.Lock()
		return h.errLocked()
	}
	if h.trial == nil {
		return nil
	}
	if asksConfirmation[f] {
		// The time to confirm starts once applied: a slow start does not
		// eat it.
		h.trial.Until = h.now().Add(TrialDuration)
		return nil
	}
	// Checked by the Applier, kept at once: the person changes it back with
	// the same switch.
	h.trial = nil
	confirmed := clone(h.confirmed)
	confirmed[f] = to
	if err := h.save(confirmed); err != nil {
		return err
	}
	h.confirmed = confirmed
	return nil
}

// asksConfirmation are the functions whose change waits for the person to
// confirm it: the USB devices only, which may take away the keyboard and
// the mouse needed to change it back; confirming with them shows they work.
// The others are kept once the Applier checked them, the person undoing
// them as they made them.
var asksConfirmation = map[Function]bool{USB: true}

// back gives f to holder after a failed change; a failure there is logged
// by the Applier and leaves current as it was found.
func (h *Holders) back(ctx context.Context, f Function, holder Holder) {
	h.mu.Lock()
	if h.mode == Session && !h.sessionOpen {
		holder = Computer
	} else if imposed := h.imposed(f); imposed != "" {
		holder = imposed
	}
	h.mu.Unlock()
	err := h.apply.Apply(context.WithoutCancel(ctx), f, holder)
	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil {
		h.current[f] = holder
	}
}

// Confirm keeps the trial of f.
func (h *Holders) Confirm(f Function) error {
	h.change.Lock()
	defer h.change.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	t := h.trial
	if t == nil || t.Function != f || t.Until.IsZero() {
		return ErrNoTrial
	}
	if h.mode == Session && !h.sessionOpen || h.imposed(f) != "" && h.imposed(f) != t.To || !h.now().Before(t.Until) {
		h.mu.Unlock()
		err := h.revert(context.Background(), f)
		h.mu.Lock()
		if err != nil {
			return err
		}
		return ErrNoTrial
	}
	confirmed := clone(h.confirmed)
	confirmed[f] = t.To
	// A choice of the administrator ends what osixia-atoll recover left.
	h.givenBack = false
	if err := h.save(confirmed); err != nil {
		return err
	}
	h.confirmed, h.trial, h.done = confirmed, nil, nil
	// The rest of its chain goes on, as the change of before.
	if r := h.rest; r != nil {
		h.rest = nil
		go func() {
			h.change.Lock()
			defer h.change.Unlock()
			_ = h.steps(context.Background(), r.target, r.steps, r.to)
		}()
	} else {
		clear(h.pending)
	}
	return nil
}

// Revert gives f back to its former holder at once, then undoes the steps
// of its chain kept before it, the last first: the whole change is undone,
// as the person asked it in one action.
func (h *Holders) Revert(ctx context.Context, f Function) error {
	h.change.Lock()
	defer h.change.Unlock()
	return h.revert(ctx, f)
}
func (h *Holders) revert(ctx context.Context, f Function) error {
	h.mu.Lock()
	t := h.trial
	if t == nil || t.Function != f {
		h.mu.Unlock()
		return ErrNoTrial
	}
	h.trial = nil
	h.rest = nil
	undo := h.done
	h.done = nil
	clear(h.pending)
	h.mu.Unlock()
	h.back(ctx, f, t.From)
	for _, d := range slices.Backward(undo) {
		h.mu.Lock()
		confirmed := clone(h.confirmed)
		if d.confirmed == "" {
			delete(confirmed, d.f)
		} else {
			confirmed[d.f] = d.confirmed
		}
		err := h.save(confirmed)
		if err == nil {
			h.confirmed = confirmed
		}
		// Not while the VM it needs could not come back: it waits for it,
		// as at the next Reconcile.
		ready := true
		for _, n := range needs[d.f] {
			ready = ready && h.current[n] == VM
		}
		h.mu.Unlock()
		if err != nil {
			return err
		}
		if d.from == Computer || ready {
			h.back(ctx, d.f, d.from)
		}
	}
	return nil
}

// Expire gives back the function of a trial left unconfirmed past its time.
// It returns when the next trial ends, zero without one.
func (h *Holders) Expire(ctx context.Context) time.Time {
	h.mu.Lock()
	t := h.trial
	h.mu.Unlock()
	if t == nil || t.Until.IsZero() {
		return time.Time{}
	}
	if h.now().Before(t.Until) {
		return t.Until
	}
	_ = h.Revert(ctx, t.Function)
	return time.Time{}
}

// SetSession tells whether the Osixia Atoll session is open; in an added
// session, closing it gives every function back to the computer, opening it
// applies the confirmed holders again, without asking.
// SetOpened tells whether a vault is open: on our ISO, the choices of the
// administrator apply from then on, everything staying apart before but
// what osixia-atoll recover gave back. Applied at the next Reconcile.
func (h *Holders) SetOpened(open bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.opened = open
}

func (h *Holders) SetSession(ctx context.Context, open bool) {
	h.mu.Lock()
	changed := h.sessionOpen != open
	h.sessionOpen = open
	// A trial does not outlive the session it was asked in.
	if !open {
		h.trial = nil
		h.rest = nil
		h.done = nil
		clear(h.pending)
	}
	h.mu.Unlock()
	if changed {
		h.Reconcile(ctx)
	}
}

// SessionOpen tells whether an Osixia Atoll session is open.
func (h *Holders) SessionOpen() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessionOpen
}

// Failing is what the Applier answers when it gave a function to its VM,
// which does not answer yet and starts again without end. A trial goes back
// on it, as on any error; a holder confirmed or imposed stays the VM, the
// computer never taking its function by itself (ARCHITECTURE.md 11.6.5,
// « VM qui échoue »).
type Failing struct{ Err error }

func (f *Failing) Error() string { return f.Err.Error() }
func (f *Failing) Unwrap() error { return f.Err }

// Kept tells whether f is to stay with its VM now, by confirmation or by
// the policy, on a computer that can run it, whether or not it answers.
func (h *Holders) Kept(f Function) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.wanted(f) == VM && h.abilities(f).VM
}

var ErrIncomplete = errors.New("Cet ordinateur n’a pas pu reprendre toutes les fonctions demandées. Réessayez.")

// GiveBack gives every function the computer can hold back to it, and keeps
// it so (osixia-atoll recover, ARCHITECTURE.md 13.4); those the policy
// imposes stay with their VM.
func (h *Holders) GiveBack(ctx context.Context) error {
	if !h.change.TryLock() {
		return ErrBusy
	}
	defer h.change.Unlock()
	h.mu.Lock()
	confirmed := clone(h.confirmed)
	for _, f := range Functions {
		if h.imposed(f) != VM && h.abilities(f).Computer {
			confirmed[f] = Computer
		}
	}
	err := h.save(confirmed)
	if err == nil {
		h.confirmed, h.trial, h.done = confirmed, nil, nil
		h.rest = nil
		clear(h.pending)
	}
	h.mu.Unlock()
	if err != nil {
		return err
	}
	h.reconcileAll(ctx)
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, f := range Functions {
		if h.current[f] != h.wanted(f) {
			return ErrIncomplete
		}
	}
	return nil
}

// Reconcile gives each function to who should hold it: first those going
// back to the computer, the functions needing the others first; then those
// going to a VM, the needed ones first. A failure leaves that function where
// it is; one going to a VM then holds back those needing it.
func (h *Holders) Reconcile(ctx context.Context) {
	h.change.Lock()
	defer h.change.Unlock()
	h.reconcileAll(ctx)
}

// The caller holds change throughout the transition.
func (h *Holders) reconcileAll(ctx context.Context) {
	reversed := slices.Clone(Functions)
	slices.Reverse(reversed)
	for _, f := range reversed {
		h.mu.Lock()
		move := h.current[f] == VM && h.wanted(f) == Computer
		// Not while a function whose VM needs it still runs its own, as when
		// that one could not go.
		for _, other := range Functions {
			move = move && !(slices.Contains(needs[other], f) && h.current[other] == VM)
		}
		h.mu.Unlock()
		if move {
			h.reconcile(ctx, f, Computer)
		}
	}
	for _, f := range Functions {
		h.mu.Lock()
		move := h.current[f] == Computer && h.wanted(f) == VM && h.abilities(f).VM
		for _, n := range needs[f] {
			move = move && h.current[n] == VM
		}
		h.mu.Unlock()
		if move {
			h.reconcile(ctx, f, VM)
		}
	}
}

func (h *Holders) reconcile(ctx context.Context, f Function, to Holder) {
	var failing *Failing
	if err := h.apply.Apply(ctx, f, to); err != nil && !(to == VM && errors.As(err, &failing)) {
		return
	}
	h.mu.Lock()
	h.current[f] = to
	h.mu.Unlock()
}

func clone(m map[Function]Holder) map[Function]Holder {
	c := make(map[Function]Holder, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// save writes the confirmed holders, readable by root alone. The caller
// holds mu.
func (h *Holders) save(confirmed map[Function]Holder) error {
	return writeConfirmed(h.path, confirmed, h.givenBack)
}

// writeConfirmed writes the confirmed holders to path, readable by root
// alone, atomically.
func writeConfirmed(path string, confirmed map[Function]Holder, back bool) error {
	return agentipc.Explain("holders: kept", agentipc.NotSaved, writeConfirmedFile(path, confirmed, back))
}

func writeConfirmedFile(path string, confirmed map[Function]Holder, back bool) error {
	b, err := json.Marshal(file{Version: version, Confirmed: confirmed, Back: back})
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".holders-*")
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
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Confirmed reads the confirmed holders kept in path, none without a file:
// osixia-atoll-agent starts in an added session without the VMs of the functions
// confirmed to the computer, as osixia-atoll recover leaves them.
func Confirmed(path string) (map[Function]Holder, error) {
	h, err := Open(path, Session, nil, func(Function) Abilities { return Abilities{} }, nil)
	if err != nil {
		return nil, err
	}
	return clone(h.confirmed), nil
}

// GiveAllBack keeps every function on the computer in path, for
// osixia-atoll recover while osixia-atoll-agent does not answer: at its next start,
// it starts none of their VMs.
func GiveAllBack(path string) error {
	confirmed := map[Function]Holder{}
	for _, f := range Functions {
		confirmed[f] = Computer
	}
	return writeConfirmed(path, confirmed, true)
}
