package main

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/osixia/atoll/agent/internal/isletimages"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// personalSpace follows where the settings of the person open are
// (ARCHITECTURE.md 2.1, « Réglages gardés par osixia-atoll-agent »): in their vault
// once open; in their space in clear without vault; nowhere while their
// vault is closed, the values of the computer applying. At each change, the
// settings are read again from there.
type personalSpace struct {
	uid int
	// person is the one of this start, empty before one is chosen.
	person func() string
	// clear and vaults are where the spaces in clear and the vaults open.
	clear, vaults string
	// state is that of the vault, as osixia-atoll-agent keeps it.
	state func(context.Context) *agentv1.VaultState
	// reload are told the folder of the space now, Closed for none.
	reload []func(personaldir.Files)

	// following serialises the follows, held while the settings are read
	// again; mu guards where and dir alone, never held while reloading:
	// a reload asks Open (the rules of the network, the Bluetooth).
	following  sync.Mutex
	mu         sync.Mutex
	where      string
	dir        *personaldir.Dir
	paused     bool
	everOpened bool
}

func newPersonalSpace(uid int, person func() string, state func(context.Context) *agentv1.VaultState) *personalSpace {
	return &personalSpace{uid: uid, person: person, clear: filepath.Join(agentipc.People, strconv.Itoa(uid)), vaults: agentipc.Spaces, state: state}
}

// place is where the settings are for state: the vault open, the space in
// clear without vault, else none, while the service of the vaults has not
// answered too: a vault not known is closed (ARCHITECTURE.md 2.1).
func (p *personalSpace) place(state *agentv1.VaultState) string {
	person := p.person()
	switch {
	case person == "", !state.GetAvailable():
		// No one chosen yet, or the vault not known: nothing of anyone.
	case state.GetOpen():
		return filepath.Join(p.vaults, person)
	case !state.GetExists():
		return filepath.Join(p.clear, person)
	}
	return ""
}

// follow reads the settings again when their place changed.
func (p *personalSpace) follow(ctx context.Context) {
	p.following.Lock()
	defer p.following.Unlock()
	where := p.place(p.state(ctx))
	p.mu.Lock()
	if where == p.where {
		p.mu.Unlock()
		return
	}
	// A suspended space must never be reopened by a snapshot or a change of
	// person. The normal follow will reconcile it after access resumes.
	if p.paused {
		p.mu.Unlock()
		return
	}
	previous := p.dir
	p.mu.Unlock()
	var next *personaldir.Dir
	if where != "" {
		d, err := personaldir.Open(where, p.uid)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// No space in clear made (the vault required): none.
		case err != nil:
			log.Printf("settings of the person: %v: those of the computer", err)
		default:
			next = d
		}
	}
	// The vault open: what osixia-atoll-agent kept in the space in clear goes
	// along, unless the vault has its own, and leaves the space in clear
	// (ARCHITECTURE.md 2.1).
	if next != nil && where == filepath.Join(p.vaults, p.person()) {
		if err := personaldir.Retire(filepath.Join(p.clear, p.person()), p.uid, next); err != nil {
			log.Printf("settings of the person: those left in clear not carried nor removed: %v", err)
		}
	}
	p.mu.Lock()
	p.where, p.dir = where, next
	p.everOpened = p.everOpened || next != nil
	p.mu.Unlock()
	var files personaldir.Files = personaldir.Closed{}
	if next != nil {
		files = next
	}
	for _, reload := range p.reload {
		reload(files)
	}
	// Once nothing writes there any more.
	if previous != nil {
		previous.Close()
	}
}

// beforeFirstOpening stays false even during a release or a change of space.
func (p *personalSpace) beforeFirstOpening() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.everOpened && p.dir == nil
}

// Open tells whether a space of the person is open: before, only what serves
// to type the secret runs (ARCHITECTURE.md 2.1).
func (p *personalSpace) Open() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dir != nil
}

// Files is the folder of the space open, Closed for none: for a system VM
// that starts after it opened.
func (p *personalSpace) Files() personaldir.Files {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dir == nil {
		return personaldir.Closed{}
	}
	return p.dir
}

// withPersonalSpace follows the space after each request: a vault opened,
// made or closed changes it.
func withPersonalSpace(call func(context.Context, *agentv1.Request) *agentv1.Response, p *personalSpace) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		p.follow(context.WithoutCancel(ctx))
		return response
	}
}

// reloadCurrent follows an explicit import into the already open space.
func (p *personalSpace) reloadCurrent() {
	p.following.Lock()
	defer p.following.Unlock()
	p.mu.Lock()
	dir := p.dir
	paused := p.paused
	p.mu.Unlock()
	if dir == nil || paused {
		return
	}
	for _, reload := range p.reload {
		reload(dir)
	}
}

// SetPaused drains the current settings operation without replacing the cached
// policy by defaults. Read it again once on resume: a system VM may have
// restarted, or an import may have asked reloadCurrent while access was paused.
// Call only after the vault has resumed when reopening access.
func (p *personalSpace) SetPaused(paused bool) {
	p.following.Lock()
	defer p.following.Unlock()
	p.mu.Lock()
	dir := p.dir
	wasPaused := p.paused
	p.paused = paused
	p.mu.Unlock()
	if dir != nil {
		dir.SetPaused(paused)
		if wasPaused && !paused {
			for _, reload := range p.reload {
				reload(dir)
			}
		}
	}
}

// release lets the vault close: the folder of the space, held open by
// osixia-atoll-agent, would keep it busy. The settings go back to those of
// the computer; the follows wait for the returned function, called once the
// closing is done, which reads them again from the space then in place (the
// vault still open, if it did not close).
func (p *personalSpace) release(ctx context.Context) func() {
	p.following.Lock()
	p.mu.Lock()
	previous := p.dir
	inVault := p.where == filepath.Join(p.vaults, p.person())
	if previous == nil || !inVault || p.paused {
		p.mu.Unlock()
		return p.following.Unlock
	}
	p.dir, p.where = nil, ""
	p.mu.Unlock()
	for _, reload := range p.reload {
		reload(personaldir.Closed{})
	}
	previous.Close()
	return func() {
		p.following.Unlock()
		p.follow(context.WithoutCancel(ctx))
	}
}

// prepareRemoval carries the private settings before unmounting, then releases
// every reader of the mount. following stays held through the service operation;
// the normal outer withPersonalSpace follows the resulting state afterwards.
func (p *personalSpace) prepareRemoval(ctx context.Context) (func(), error) {
	p.following.Lock()
	p.mu.Lock()
	previous := p.dir
	where := p.where
	paused := p.paused
	p.mu.Unlock()
	if paused {
		p.following.Unlock()
		return nil, personaldir.ErrPaused
	}
	if previous == nil || where != filepath.Join(p.vaults, p.person()) {
		p.following.Unlock()
		return nil, errors.New("Votre espace doit être ouvert avant de retirer son code de déverrouillage.")
	}
	if err := isletimages.Carry(ctx, where, filepath.Join(p.clear, p.person()), p.uid, agentipc.Images); err != nil {
		p.following.Unlock()
		return nil, err
	}
	next, err := personaldir.Open(filepath.Join(p.clear, p.person()), p.uid)
	if err != nil {
		p.following.Unlock()
		return nil, err
	}
	reader, err := personaldir.OpenReadOnly(where, p.uid)
	if err != nil {
		next.Close()
		p.following.Unlock()
		return nil, err
	}
	p.mu.Lock()
	p.dir = nil
	p.where = ""
	p.mu.Unlock()
	for _, reload := range p.reload {
		reload(personaldir.Closed{})
	}
	previous.Close()
	err = reader.CopyTo(next)
	reader.Close()
	next.Close()
	if err != nil {
		p.following.Unlock()
		return nil, err
	}
	return p.following.Unlock, nil
}

func (p *personalSpace) referenceSpace(person string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.paused {
		return "", personaldir.ErrPaused
	}
	if person == "" || person != p.person() || p.dir == nil || p.where == "" {
		return "", personaldir.ErrClosed
	}
	return p.where, nil
}
