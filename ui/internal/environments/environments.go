// Package environments lists the environments of the station, drives their
// VMs and chooses the one shown on the screens.
//
// The prototype has no agent: an Engine drives the VMs directly, libvirt in
// the session of the user (Libvirt) or a simulation for the placeholder
// environments (Simulated). The agent will take this role (ARCHITECTURE.md
// 11.1), behind the same operations.
//
// Several environments may run. Each one has its host screens (Layout), its
// primary screen first; environments on screens apart are shown at once.
package environments

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Environment is an environment of the station: its stable identifier, which
// names its VM, its name, its icon and its colour shown in the bars.
type Environment struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Color string `json:"color"`
	Icon  string `json:"icon"`
	// Backupable allows local restore points. A future configuration policy
	// will set this capability and its schedule; ephemeral environments do not have it.
	Backupable bool `json:"backupable"`
	// Imported is true for an islet added from a file (package islets), which
	// can be removed; Verified tells that a key we trust signed its file.
	Imported bool `json:"imported"`
	Verified bool `json:"verified"`
	// Publisher is who signed it, its identifier here and its name for the
	// page (desktop.App); empty for an islet not verified, whatever its file
	// says (ARCHITECTURE.md 12.9).
	Publisher string `json:"publisher,omitempty"`
	// ImageName names its image, of which one more instance may be made
	// (islets.Store.NewInstance); empty when none may.
	ImageName string `json:"imageName,omitempty"`
	// Screens is the most screens its VM shows, 0 for those of the host.
	Screens int `json:"-"`
}

// builtin is the prototype list of environments: empty, all islets coming
// from their recipes,
// added as those of a person (make dev-islets; Windows from atoll/islets-private,
// ARCHITECTURE.md 12.9). The tests fill it (UseFixtures).
var builtin []Environment

// Find returns the environment of an identifier.
func Find(id string) (Environment, bool) {
	all := List()
	i := slices.IndexFunc(all, func(e Environment) bool { return e.ID == id })
	if i < 0 {
		return Environment{}, false
	}
	return personalized(all[i]), true
}

// appearance holds the colours and icons chosen over those of the catalog.
var appearance = struct {
	sync.Mutex
	colors map[string]string
	icons  map[string]string
}{colors: map[string]string{}, icons: map[string]string{}}

// SetColor gives an environment the colour the user chose, a CSS hex colour
// "#rrggbb"; empty gives back the colour of the catalog.
func SetColor(id, color string) error {
	if _, ok := Find(id); !ok {
		return errors.New(errUnknown)
	}
	if color != "" && !ValidColor(color) {
		return errors.New("Couleur invalide.")
	}
	appearance.Lock()
	defer appearance.Unlock()
	if color == "" {
		delete(appearance.colors, id)
	} else {
		appearance.colors[id] = strings.ToLower(color)
	}
	return nil
}

// ValidColor checks a CSS hex colour "#rrggbb".
func ValidColor(color string) bool {
	if len(color) != 7 || color[0] != '#' {
		return false
	}
	_, err := strconv.ParseUint(color[1:], 16, 32)
	return err == nil
}

// personalized applies the colour and icon the user chose.
func personalized(e Environment) Environment {
	appearance.Lock()
	defer appearance.Unlock()
	if c, ok := appearance.colors[e.ID]; ok {
		e.Color = c
	}
	if icon, ok := appearance.icons[e.ID]; ok {
		e.Icon = icon
	}
	return e
}

// IDs lists the identifiers of the environments, by which the network and
// peripheral settings name them: their names change (ARCHITECTURE.md 10.4).
func IDs() []string {
	all := List()
	ids := make([]string, len(all))
	for i, e := range all {
		ids[i] = e.ID
	}
	return ids
}

// Colors gives the colour of each environment by identifier, as the
// devices name it.
func Colors() map[string]string {
	colors := map[string]string{}
	for _, e := range List() {
		colors[e.ID] = personalized(e).Color
	}
	return colors
}

// State is the state of the VM of an environment.
type State string

const (
	StateUnknown State = "unknown"
	// StateAbsent: the VM is not installed.
	StateAbsent  State = "absent"
	StateOff     State = "off"
	StateRunning State = "running"
	StatePaused  State = "paused"
	// StateSaved: the VM is paused, its memory sent to the swap of the host
	// (standby): it resumes at once, its memory coming back as needed.
	StateSaved State = "saved"
)

// inMemory tells whether a VM takes memory on the host: running or paused,
// not in standby.
func inMemory(s State) bool { return s == StateRunning || s == StatePaused }

// Release is what happens to the environments in memory of a group when one
// of another group starts: they stop cleanly, or go to standby, paused with
// their memory sent to the swap of the host. A pause, which frees nothing,
// is only an action of the person on one environment (Control).
type Release string

const (
	ReleaseStop    Release = "stop"
	ReleasePause   Release = "pause"
	ReleaseStandby Release = "standby"
	// ReleaseNone allows cohabitation with another ReleaseNone group.
	ReleaseNone Release = "none"
)

// ValidRelease checks what a group does when another starts.
func ValidRelease(r Release) bool {
	return r == ReleaseStop || r == ReleaseStandby
}

// validAction checks an action of the person on one environment.
func validAction(r Release) bool {
	return r == ReleasePause || ValidRelease(r)
}

// Layout gives the host screens of each environment, by identifier, in the
// order of its screens: screen 1 of the VM on the first one.
type Layout map[string][]string

// Engine drives the VMs.
type Engine interface {
	State(ctx context.Context, id string) (State, error)
	// Start starts the VM, or resumes it when paused.
	Start(ctx context.Context, id string) error
	Pause(ctx context.Context, id string) error
	// Stop asks the guest to shut down and waits until it is off, or the end
	// of ctx, returning its error then; it tells the time the islet is given
	// (stopAsked).
	Stop(ctx context.Context, id string) error
	// Kill stops the VM at once, as pulling its plug: its unsaved work is
	// lost.
	Kill(ctx context.Context, id string) error
	// Show shows the screens of a running VM on the host screens of its
	// layout; Hide closes them, the VM goes on.
	Show(ctx context.Context, e Environment, screens []string) error
	Hide(id string)
	// Reclaim sends the memory of a paused VM to the swap of the host: it no
	// longer takes memory, and resumes at once, its memory coming back as
	// needed.
	Reclaim(ctx context.Context, id string) error
	// SetNetwork plugs or unplugs the network card of the VM, now and for its
	// next starts.
	SetNetwork(ctx context.Context, id string, on bool) error
}

// ErrNotClosed ends the message of a close the guest did not follow in time,
// a dialog of the guest holding it or the request ignored: the interface
// then offers to force it (Manager.Kill).
var ErrNotClosed = errors.New("vous pouvez forcer sa fermeture")

// Operation is what is being done to an environment, shown while it lasts:
// it opens, closes, or is put aside, paused or put in standby.
type Operation string

const (
	OperationOpening   Operation = "opening"
	OperationClosing   Operation = "closing"
	OperationReleasing Operation = "releasing"
	OperationSaving    Operation = "saving"
	OperationRestoring Operation = "restoring"
	OperationDeleting  Operation = "deleting-backup"
	OperationRemoving  Operation = "removing"
	OperationResetting Operation = "resetting"
	OperationUpdating  Operation = "updating"
	OperationCopying   Operation = "copying"
)

// operationWords say an operation under way, after « en cours ».
var operationWords = map[Operation]string{OperationOpening: "d’ouverture", OperationClosing: "de fermeture", OperationReleasing: "de mise en pause", OperationSaving: "de sauvegarde", OperationRestoring: "de restauration", OperationDeleting: "de suppression d’une sauvegarde", OperationRemoving: "de retrait", OperationResetting: "de réinitialisation", OperationUpdating: "de mise à jour"}

// Status is an environment with the state of its VM, as the interface shows
// it.
type Status struct {
	Environment
	State State `json:"state"`
	// Shown is true for an environment shown on its screens.
	Shown bool `json:"shown"`
	// Operation is the operation under way on it, empty without.
	Operation Operation `json:"operation"`
	// Unplugged is true for an environment put aside, still open, because
	// its screens were unplugged (SetLayoutAside), until it shows again.
	Unplugged bool `json:"unplugged"`
	// Stuck is true for an environment still on at the end of the time its
	// close is given, the close waiting on behind or ended (ErrNotClosed),
	// until it is off: the interface offers to force it.
	Stuck bool `json:"stuck"`
	// OpenFailed is true for an environment whose last opening failed, until
	// it opens or is restored: its card offers to go back in time
	// (ARCHITECTURE.md 11.2.5).
	OpenFailed bool `json:"openFailed"`
}

// operation is an operation under way (Begin), with the screens it opens on.
type operation struct {
	id      string
	kind    Operation
	screens []string
}

// Manager follows the environments and shows them on their screens. Several
// environments may be shown at once, on screens apart: an environment shown
// on a screen of another one takes it, and the other one follows the
// background behaviour.
type Manager struct {
	Engine Engine
	// Held tells an islet paused for want of room (ARCHITECTURE.md 11.2.3),
	// which only the person opens again; nil, none.
	Held func(id string) bool
	// lockShown and lockPaused are the environments shown and those paused
	// by the lock of the computer (Lock), nil while unlocked.
	lockShown, lockPaused []string
	// KeepRunning tells whether an environment keeps running once no screen
	// shows it, within its archipelago (ARCHITECTURE.md 10.2); without, or
	// false, it pauses.
	KeepRunning func(id string) bool
	// OnChange is called after each change of a state or of the environments
	// shown; it must not block.
	OnChange func()
	// OnResumed is told an islet running again after a pause or a standby,
	// its clock having stopped meanwhile. Optional; it must not block.
	OnResumed func(id string)
	// Group gives membership; Release chooses whether groups may cohabit.
	// Nil puts every environment in one group.
	Group func(id string) string
	// Release gives what happens to the environments in memory of a group
	// when another group starts: standby, stop or none. Nil puts them in
	// standby.
	Release func(group string) Release
	// Busy lists the environments a send of files between islets needs
	// running (ARCHITECTURE.md 11.7). Put in the background meanwhile, they
	// only close their screens: their background behaviour waits for the
	// end of the send (Settle). The separation of the groups and the
	// requests of the person still apply at once. Nil keeps none. It must
	// not call the Manager.
	Busy func() []string

	// use serialises the changes of the environments shown.
	use    sync.Mutex
	mu     sync.Mutex
	states map[string]State
	// standby holds the environments paused with their memory in swap, shown
	// as StateSaved until they run or stop.
	standby map[string]bool
	// shown lists the environments shown, the last shown last; their screens
	// never overlap.
	shown  []string
	layout Layout
	// ops holds the operations under way, by environment, at once only within
	// one group (Begin); releasing holds the environments being put aside
	// meanwhile, to make room or to leave a screen.
	ops       map[string]*operation
	releasing map[string]bool
	// stuck holds the environments still on after a close they did not
	// follow (ErrNotClosed), which the interface offers to force.
	stuck map[string]bool
	// failed holds the environments whose last opening failed (OpenFailed).
	failed map[string]bool
	// unplugged holds the environments put aside because their screens were
	// unplugged, until they show again or close.
	unplugged map[string]bool
	// deferred holds the environments whose background behaviour waits
	// for the end of a send (Busy), or opened only for one (Aside).
	deferred map[string]bool
}

const (
	poll      = 2 * time.Second
	opTimeout = 30 * time.Second
	// releaseTimeout bounds a release, as long as the memory of the VM is
	// large.
	releaseTimeout = 2 * time.Minute
	errUnknown     = "Îlot inconnu."
)

// stuckAfter is how long a close may last before the environment is said
// stuck, the question of forcing it asked while the close goes on waiting
// (ARCHITECTURE.md 11.1.2), until the engine tells the time of the islet
// (stopAsked): one that closes by itself afterwards asks nothing more. A
// variable for the tests.
var stuckAfter = 30 * time.Second

// askedKey carries in the context of a close the function the engine calls
// with the time the islet is given, once its stop is asked.
type askedKey struct{}

// stopAsked tells the close under ctx the time the islet is given to stop,
// counted from now.
func stopAsked(ctx context.Context, d time.Duration) {
	if wait, ok := ctx.Value(askedKey{}).(func(time.Duration)); ok && d > 0 {
		wait(d)
	}
}

// Run follows the states of the VMs until ctx ends, and closes the screens of
// an environment shown when its VM stops, for example from the guest. With
// osixia-atoll-agent, they are read again only when one changes (OnLifecycle); an
// engine without its events, as in the tests, is read every poll.
func (m *Manager) Run(ctx context.Context) {
	if events, ok := m.Engine.(interface {
		OnLifecycle(context.Context, func(string), func())
	}); ok {
		wake := make(chan struct{}, 1)
		signal := func() {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
		events.OnLifecycle(ctx, func(string) { signal() }, signal)
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
			}
			m.refresh(ctx, false)
		}
	}
	for {
		m.refresh(ctx, false)
		select {
		case <-ctx.Done():
			return
		case <-time.After(poll):
		}
	}
}

func (m *Manager) refresh(ctx context.Context, shownChanged bool) {
	states := map[string]State{}
	if reader, ok := m.Engine.(interface {
		States(context.Context) (map[string]State, error)
	}); ok {
		// One fresh reading for the catalogue, never an authorization cache.
		all, err := reader.States(ctx)
		if err != nil {
			log.Printf("environments: states: %v", err)
		}
		for _, e := range List() {
			state, found := all[e.ID]
			if err != nil || !found {
				state = StateUnknown
			}
			states[e.ID] = state
		}
	} else {
		for _, e := range List() {
			s, err := m.Engine.State(ctx, e.ID)
			if err != nil {
				log.Printf("environments: %s: %v", e.ID, err)
				s = StateUnknown
			}
			states[e.ID] = s
		}
	}
	m.mu.Lock()
	for id, s := range states {
		if s != StatePaused {
			delete(m.standby, id)
		} else if m.standby[id] {
			states[id] = StateSaved
		}
	}
	changed := !mapsEqual(states, m.states)
	// Paused or asleep, then running: its clock stopped meanwhile.
	var resumed []string
	for id, s := range states {
		if was := m.states[id]; s == StateRunning && (was == StatePaused || was == StateSaved) {
			resumed = append(resumed, id)
		}
	}
	m.states = states
	var gone []string
	m.shown = slices.DeleteFunc(m.shown, func(id string) bool {
		if states[id] == StateOff || states[id] == StateAbsent || states[id] == StateSaved {
			gone = append(gone, id)
			return true
		}
		return false
	})
	m.mu.Unlock()
	for _, id := range gone {
		m.Engine.Hide(id)
	}
	if m.OnResumed != nil {
		for _, id := range resumed {
			m.OnResumed(id)
		}
	}
	if (changed || shownChanged || len(gone) > 0) && m.OnChange != nil {
		m.OnChange()
	}
}

func mapsEqual(a, b map[string]State) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// overlap reports whether two lists of screens share one.
func overlap(a, b []string) bool {
	return slices.ContainsFunc(a, func(s string) bool { return slices.Contains(b, s) })
}

// Statuses lists the environments with their state.
func (m *Manager) Statuses() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	all := List()
	list := make([]Status, len(all))
	for i, e := range all {
		s, ok := m.states[e.ID]
		if !ok {
			s = StateUnknown
		}
		var op Operation
		if o, ok := m.ops[e.ID]; ok {
			op = o.kind
		} else if m.releasing[e.ID] {
			op = OperationReleasing
		}
		shown := slices.Contains(m.shown, e.ID)
		list[i] = Status{Environment: personalized(e), State: s, Shown: shown, Operation: op,
			Unplugged: m.unplugged[e.ID] && !shown && (inMemory(s) || s == StateSaved),
			Stuck:     m.stuck[e.ID] && s != StateOff && s != StateAbsent, OpenFailed: m.failed[e.ID]}
	}
	return list
}

// Begin marks an operation on an environment until end is called, so that
// the interface and the bars show it wherever it was asked from; screens are
// those it opens on. Operations on environments that may be in memory
// together, of one group, run at once; one on the same environment, or on
// an environment of another group, which could release it or be released
// by it, is refused, saying which one runs, rather than mixed with it.
func (m *Manager) Begin(id string, kind Operation, screens []string) (end func(), err error) {
	if _, ok := Find(id); !ok {
		return nil, errors.New(errUnknown)
	}
	m.mu.Lock()
	for other, op := range m.ops {
		if other == id || m.separation(other, id) != ReleaseNone {
			busy, _ := Find(other)
			words := operationWords[op.kind]
			m.mu.Unlock()
			return nil, fmt.Errorf("%s est en cours %s : attendez la fin.", busy.Name, words)
		}
	}
	if m.ops == nil {
		m.ops = map[string]*operation{}
	}
	m.ops[id] = &operation{id: id, kind: kind, screens: slices.Clone(screens)}
	m.mu.Unlock()
	m.changed()
	return func() {
		m.mu.Lock()
		delete(m.ops, id)
		m.mu.Unlock()
		m.changed()
	}, nil
}

// Operation returns the operation under way on an environment and the
// screens it opens on, false without.
func (m *Manager) Operation(id string) (kind Operation, screens []string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	op, ok := m.ops[id]
	if !ok {
		return "", nil, false
	}
	return op.kind, slices.Clone(op.screens), true
}

// setReleasing marks an environment being put aside, or no longer.
func (m *Manager) setReleasing(id string, on bool) {
	m.mu.Lock()
	if m.releasing == nil {
		m.releasing = map[string]bool{}
	}
	if on {
		m.releasing[id] = true
	} else {
		delete(m.releasing, id)
	}
	m.mu.Unlock()
	m.changed()
}

func (m *Manager) changed() {
	if m.OnChange != nil {
		m.OnChange()
	}
}

// Shown returns the environment shown last, false when none is.
func (m *Manager) Shown() (Environment, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.shown) == 0 {
		return Environment{}, false
	}
	return Find(m.shown[len(m.shown)-1])
}

// ShownOn returns the environment shown on a host screen.
func (m *Manager) ShownOn(output string) (Environment, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range m.shown {
		if slices.Contains(m.layout[id], output) {
			return Find(id)
		}
	}
	return Environment{}, false
}

// Screens returns the host screens of an environment, its primary screen
// first.
func (m *Manager) Screens(id string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.layout[id])
}

// SetLayout changes the host screens of the environments. An environment
// shown whose screens change is shown again on its new screens; when the
// screens of environments shown now overlap, the one shown last keeps them
// and the others follow the background behaviour.
func (m *Manager) SetLayout(ctx context.Context, layout Layout) error {
	return m.SetLayoutAside(ctx, layout, nil)
}

// Reshow shows again the environments shown on outputs, host screens whose
// place, size or size of display changed: their windows take their new
// place under the bar, which the labwc rules give them when they map.
func (m *Manager) Reshow(ctx context.Context, outputs []string) error {
	if len(outputs) == 0 {
		return nil
	}
	m.use.Lock()
	defer m.use.Unlock()
	m.mu.Lock()
	var ids []string
	for _, id := range m.shown {
		if overlap(m.layout[id], outputs) {
			ids = append(ids, id)
		}
	}
	layout := maps.Clone(m.layout)
	m.mu.Unlock()
	var errs []error
	for _, id := range ids {
		e, _ := Find(id)
		m.Engine.Hide(id)
		if err := m.Engine.Show(ctx, e, layout[id]); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// SetLayoutAside changes the layout as SetLayout does, the environments

// aside, shown but whose screens were unplugged and without a free one, put
// aside rather than over another: closed on their screens and paused, never
// stopped, whatever the background behaviour, and marked unplugged until
// they show again.
func (m *Manager) SetLayoutAside(ctx context.Context, layout Layout, aside []string) error {
	m.use.Lock()
	defer m.use.Unlock()
	m.mu.Lock()
	previous := m.layout
	m.layout = layout
	var kept, covered, taken []string
	for i := len(m.shown) - 1; i >= 0; i-- {
		id := m.shown[i]
		if len(layout[id]) == 0 || overlap(layout[id], taken) {
			covered = append(covered, id)
			continue
		}
		taken = append(taken, layout[id]...)
		kept = append([]string{id}, kept...)
	}
	m.shown = kept
	m.mu.Unlock()
	var errs []error
	for _, id := range kept {
		if slices.Equal(previous[id], layout[id]) {
			continue
		}
		e, _ := Find(id)
		m.Engine.Hide(id)
		if err := m.Engine.Show(ctx, e, layout[id]); err != nil {
			m.mu.Lock()
			m.shown = slices.DeleteFunc(m.shown, func(s string) bool { return s == id })
			m.mu.Unlock()
			errs = append(errs, err)
		}
	}
	busy := m.busy()
	var unplugged []string
	covered = slices.DeleteFunc(covered, func(id string) bool {
		if slices.Contains(aside, id) {
			unplugged = append(unplugged, id)
			return true
		}
		return false
	})
	var running []string
	for _, id := range covered {
		if slices.ContainsFunc(kept, func(other string) bool {
			return m.group(other) != m.group(id) && m.separation(id, other) == ReleaseNone && overlap(previous[id], layout[other])
		}) {
			running = append(running, id)
		}
	}
	errs = append(errs, m.toBackground(ctx, covered, running)...)
	for _, id := range unplugged {
		m.Engine.Hide(id)
		if slices.Contains(busy, id) {
			m.setDeferred(id, true)
		} else {
			errs = append(errs, m.background(ctx, id))
		}
		m.mu.Lock()
		if m.unplugged == nil {
			m.unplugged = map[string]bool{}
		}
		m.unplugged[id] = true
		m.mu.Unlock()
	}
	// The screens of the environments changed, whether shown or not.
	m.refresh(ctx, true)
	return errors.Join(errs...)
}

// Prepare starts or resumes the VM of an environment before it is shown. A
// close it did not follow no longer stands: opened again, it closes as
// usual.
func (m *Manager) Prepare(ctx context.Context, id string) error {
	e, ok := Find(id)
	if !ok {
		return errors.New(errUnknown)
	}
	m.mu.Lock()
	delete(m.stuck, id)
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	state, err := m.Engine.State(ctx, id)
	if err != nil {
		return err
	}
	switch state {
	case StateAbsent:
		return fmt.Errorf("%s n’est pas encore installé : contactez votre support.", e.Name)
	case StateRunning:
		return nil
	}
	err = m.Engine.Start(ctx, id)
	m.refresh(ctx, false)
	return err
}

// Show shows an environment on its screens, then applies the background
// behaviour to the environments shown on one of them before. Its VM must
// run (Prepare).
func (m *Manager) Show(ctx context.Context, id string) error {
	e, ok := Find(id)
	if !ok {
		return errors.New(errUnknown)
	}
	m.use.Lock()
	defer m.use.Unlock()
	m.mu.Lock()
	screens := m.layout[id]
	shown := slices.Contains(m.shown, id)
	var covered []string
	for _, other := range m.shown {
		if other != id && overlap(m.layout[other], screens) {
			covered = append(covered, other)
		}
	}
	m.mu.Unlock()
	if shown {
		return nil
	}
	// The new screens come above the previous ones before these close.
	if err := m.Engine.Show(ctx, e, screens); err != nil {
		// Not a wait given up: an opening that went wrong.
		if ctx.Err() == nil {
			m.setFailed(id, true)
		}
		return err
	}
	m.setFailed(id, false)
	m.mu.Lock()
	m.shown = append(slices.DeleteFunc(m.shown, func(s string) bool { return slices.Contains(covered, s) }), id)
	delete(m.unplugged, id)
	delete(m.deferred, id)
	m.mu.Unlock()
	var running []string
	for _, other := range covered {
		if m.group(other) != m.group(id) && m.separation(other, id) == ReleaseNone {
			running = append(running, other)
		}
	}
	err := errors.Join(m.toBackground(ctx, covered, running)...)
	m.refresh(ctx, true)
	return err
}

// toBackground closes the screens of environments no longer shown and
// applies the background behaviour except to cohabiting groups kept running.
func (m *Manager) toBackground(ctx context.Context, ids, running []string) []error {
	var errs []error
	busy := m.busy()
	for _, id := range ids {
		if slices.Contains(running, id) {
			m.Engine.Hide(id)
			continue
		}
		if slices.Contains(busy, id) {
			m.Engine.Hide(id)
			m.setDeferred(id, true)
			continue
		}
		m.setReleasing(id, true)
		defer m.setReleasing(id, false)
		m.Engine.Hide(id)
		errs = append(errs, m.background(ctx, id))
	}
	return errs
}

// background applies the background behaviour to an environment: it
// pauses, unless set to keep running.
func (m *Manager) background(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	if m.KeepRunning != nil && m.KeepRunning(id) {
		return nil
	}
	return m.Engine.Pause(ctx, id)
}

// Rest pauses an environment no longer set to keep running, if it runs in
// the background for that alone: not shown, needed by no send, and its
// archipelago does not leave it open beside the others.
func (m *Manager) Rest(ctx context.Context, id string) error {
	if m.release(m.group(id)) == ReleaseNone || slices.Contains(m.busy(), id) {
		return nil
	}
	m.use.Lock()
	defer m.use.Unlock()
	m.mu.Lock()
	hidden := !slices.Contains(m.shown, id) && !m.deferred[id] && m.lockShown == nil
	m.mu.Unlock()
	if !hidden {
		return nil
	}
	if s, err := m.Engine.State(ctx, id); err != nil || s != StateRunning {
		return nil
	}
	m.setReleasing(id, true)
	err := m.background(ctx, id)
	m.setReleasing(id, false)
	m.refresh(ctx, true)
	return err
}

func (m *Manager) busy() []string {
	if m.Busy == nil {
		return nil
	}
	return m.Busy()
}

func (m *Manager) setDeferred(id string, on bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !on {
		delete(m.deferred, id)
		return
	}
	if m.deferred == nil {
		m.deferred = map[string]bool{}
	}
	m.deferred[id] = true
}

// Aside marks an environment opened for a send without being shown: unless
// it shows meanwhile, it follows the background behaviour once the send
// ends (Settle).
func (m *Manager) Aside(id string) {
	m.use.Lock()
	defer m.use.Unlock()
	m.mu.Lock()
	shown := slices.Contains(m.shown, id)
	m.mu.Unlock()
	if !shown {
		m.setDeferred(id, true)
	}
}

// Settle applies the background behaviour that waited for a send to the
// environments no send needs any more, not shown and still running, those
// put aside because their screens were unplugged too. To call when the
// sends change.
func (m *Manager) Settle(ctx context.Context) error {
	m.mu.Lock()
	none := len(m.deferred) == 0
	m.mu.Unlock()
	if none {
		return nil
	}
	m.use.Lock()
	defer m.use.Unlock()
	busy := m.busy()
	m.mu.Lock()
	var ids []string
	for id := range m.deferred {
		if !slices.Contains(busy, id) && !slices.Contains(m.shown, id) {
			ids = append(ids, id)
			delete(m.deferred, id)
		}
	}
	m.mu.Unlock()
	if len(ids) == 0 {
		return nil
	}
	var errs []error
	for _, id := range ids {
		if s, err := m.Engine.State(ctx, id); err != nil || s != StateRunning {
			continue
		}
		m.setReleasing(id, true)
		errs = append(errs, m.background(ctx, id))
		m.setReleasing(id, false)
	}
	m.refresh(ctx, true)
	return errors.Join(errs...)
}

// Close closes the screens of the environments shown, when the interface
// quits.
func (m *Manager) Close() {
	m.mu.Lock()
	shown := slices.Clone(m.shown)
	m.mu.Unlock()
	for _, id := range shown {
		m.Engine.Hide(id)
	}
}

// SetNetwork plugs or unplugs the network card of the VM of an environment.
func (m *Manager) SetNetwork(ctx context.Context, id string, on bool) error {
	if _, ok := Find(id); !ok {
		return errors.New(errUnknown)
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	return m.Engine.SetNetwork(ctx, id, on)
}

// group gives the archipelago of an environment, "1" without Group.
func (m *Manager) group(id string) string {
	if m.Group == nil {
		return "1"
	}
	return m.Group(id)
}

// release gives what happens to the environments of a group when one of
// another group starts, a standby without Release.
func (m *Manager) release(group string) Release {
	if m.Release == nil {
		return ReleaseStandby
	}
	return m.Release(group)
}

// Isolate releases the environments in memory, running or paused, of
// another group than id, before id starts, preserving their group's choice
// unless it is None and the incoming group requires separation: they stop
// cleanly, pause, or go to standby, paused with their memory sent to the
// swap of the host. Those shown close once released. A failure stops there,
// the environment still shown.
func (m *Manager) Isolate(ctx context.Context, id string) error {
	if _, ok := Find(id); !ok {
		return errors.New(errUnknown)
	}
	m.use.Lock()
	defer m.use.Unlock()
	var others []string
	m.mu.Lock()
	standby := maps.Clone(m.standby)
	m.mu.Unlock()
	for _, e := range List() {
		if e.ID == id || standby[e.ID] || m.separation(e.ID, id) == ReleaseNone {
			continue
		}
		if s, err := m.Engine.State(ctx, e.ID); err == nil && inMemory(s) {
			others = append(others, e.ID)
		}
	}
	var err error
	for _, other := range others {
		m.setReleasing(other, true)
		release := m.separation(other, id)
		// A clean stop lasts until it is off: as in Control, it does not hold
		// the others, above all the lock of the computer.
		if release == ReleaseStop {
			m.use.Unlock()
		}
		err = m.apply(ctx, other, release)
		if release == ReleaseStop {
			m.use.Lock()
		}
		m.setReleasing(other, false)
		if err != nil {
			break
		}
		m.mu.Lock()
		m.shown = slices.DeleteFunc(m.shown, func(s string) bool { return s == other })
		m.mu.Unlock()
		m.Engine.Hide(other)
	}
	if len(others) > 0 {
		m.refresh(ctx, true)
	}
	return err
}

// Control pauses, puts in standby or stops the VM of an environment, as its
// group would release it, on the request of the user from its page or the
// home page. An environment shown closes first.
func (m *Manager) Control(ctx context.Context, id string, action Release) error {
	if _, ok := Find(id); !ok {
		return errors.New(errUnknown)
	}
	if !validAction(action) {
		return errors.New("Action inconnue.")
	}
	// Its screens close at once; its VM then pauses or stops without holding
	// the others, as a clean stop lasts until it is off.
	m.use.Lock()
	m.mu.Lock()
	m.shown = slices.DeleteFunc(m.shown, func(s string) bool { return s == id })
	delete(m.unplugged, id)
	delete(m.deferred, id)
	m.mu.Unlock()
	m.Engine.Hide(id)
	m.use.Unlock()
	err := m.apply(ctx, id, action)
	m.refresh(ctx, true)
	return err
}

// Kill stops an environment at once, after a close it did not follow: as
// pulling its plug, its unsaved work is lost, which the interface asks
// first.
func (m *Manager) Kill(ctx context.Context, id string) error {
	if _, ok := Find(id); !ok {
		return errors.New(errUnknown)
	}
	m.use.Lock()
	defer m.use.Unlock()
	m.mu.Lock()
	m.shown = slices.DeleteFunc(m.shown, func(s string) bool { return s == id })
	delete(m.unplugged, id)
	delete(m.deferred, id)
	m.mu.Unlock()
	m.Engine.Hide(id)
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	err := m.Engine.Kill(ctx, id)
	if err == nil {
		m.mu.Lock()
		delete(m.stuck, id)
		delete(m.standby, id)
		m.mu.Unlock()
	}
	m.refresh(ctx, true)
	return err
}

// apply stops an environment cleanly, pauses it, or puts it in standby.
func (m *Manager) apply(ctx context.Context, id string, release Release) error {
	m.setDeferred(id, false)
	if release == ReleaseStop {
		return m.stop(ctx, id)
	}
	ctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()
	if s, err := m.Engine.State(ctx, id); err != nil || s != StatePaused {
		if err := m.Engine.Pause(ctx, id); err != nil {
			return err
		}
	}
	if release == ReleaseStandby {
		if err := m.Engine.Reclaim(ctx, id); err != nil {
			return err
		}
		m.mu.Lock()
		if m.standby == nil {
			m.standby = map[string]bool{}
		}
		m.standby[id] = true
		m.mu.Unlock()
	}
	return nil
}

// stop stops an environment cleanly, waiting until its VM is off or the
// close is cancelled. Still on at the end of the time it is given, the islet
// is said stuck, the close going on waiting (ARCHITECTURE.md 11.1.2), whoever
// asked for it: stuckAfter until the engine tells its own time, once the stop
// is asked (stopAsked).
func (m *Manager) stop(ctx context.Context, id string) error {
	var asked struct {
		sync.Mutex
		timer *time.Timer
		ended bool
	}
	wait := func(d time.Duration) {
		asked.Lock()
		defer asked.Unlock()
		if asked.ended {
			return
		}
		if asked.timer != nil {
			asked.timer.Stop()
		}
		asked.timer = time.AfterFunc(d, func() {
			asked.Lock()
			if asked.ended {
				asked.Unlock()
				return
			}
			m.setStuck(id, true)
			asked.Unlock()
			// Said at once to the interface, the states unchanged.
			m.refresh(ctx, true)
		})
	}
	// One that did not follow a close before is given its time again.
	m.setStuck(id, false)
	wait(stuckAfter)
	err := m.Engine.Stop(context.WithValue(ctx, askedKey{}, wait), id)
	asked.Lock()
	asked.ended = true
	asked.timer.Stop()
	asked.Unlock()
	m.setStuck(id, errors.Is(err, ErrNotClosed))
	return err
}

func (m *Manager) setStuck(id string, stuck bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stuck == nil {
		m.stuck = map[string]bool{}
	}
	m.stuck[id] = stuck
}

// setFailed marks whether the last opening of an environment failed.
func (m *Manager) setFailed(id string, failed bool) {
	m.mu.Lock()
	if m.failed == nil {
		m.failed = map[string]bool{}
	}
	changed := m.failed[id] != failed
	m.failed[id] = failed
	m.mu.Unlock()
	if changed && m.OnChange != nil {
		m.OnChange()
	}
}
