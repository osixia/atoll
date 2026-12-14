package personal

import (
	"context"
	"errors"
	"log"
	"os"
	"sync"
)

// The door on the space of the person (ARCHITECTURE.md 11.1.3): what the
// interface reads or writes in it at its own pace (preferences, screens,
// pictures, catalogs, islet updates, copies) passes by it. The interface
// closes it while the computer is locked, the lid closed included, once the
// accesses under way have ended, and tells osixia-atoll-agent so, before the vault
// is set aside; it opens again at the unlock. Closed, an access is refused
// at once, never blocked: a write waits in memory (Kept), a task is taken
// up again at the opening (Later). What the locked screen, the bars and the
// backdrops show was read before.

// ErrSetAside refuses an access while the door is closed.
var ErrSetAside = errors.New("Cet ordinateur est verrouillé : cela reprendra au déverrouillage.")

var errReopened = errors.New("personal: the space opened again meanwhile")

// envAside tells a window the interface starts while the door is closed to
// read nothing of the space (Inherit); the state of the bars opens it again
// (SetAside).
const envAside = "OSIXIA_ATOLL_SPACE_ASIDE"

type door struct {
	mu     sync.Mutex
	closed bool
	// active counts the accesses under way; idle is closed when it falls
	// to 0, for a closing that waits.
	active int
	idle   chan struct{}
	// stop is cancelled at the closing: the contexts given by Enter end
	// with it.
	stop   context.Context
	cancel context.CancelFunc
	// later runs at the opening, by key.
	later map[any]func()
}

func newDoor() *door {
	d := &door{later: map[any]func(){}}
	d.stop, d.cancel = context.WithCancel(context.Background())
	return d
}

var gate = newDoor()

// Use enters the space for an access that is waited for by the closing;
// leave ends it. Closed, ErrSetAside at once.
func Use() (leave func(), err error) {
	_, leave, err = gate.enter(nil)
	return leave, err
}

// Enter enters the space for an access that can stop cleanly: its context,
// from parent, is cancelled as soon as the door closes, which then waits
// for leave.
func Enter(parent context.Context) (context.Context, func(), error) {
	return gate.enter(parent)
}

func (d *door) enter(parent context.Context) (context.Context, func(), error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, nil, ErrSetAside
	}
	d.active++
	var ctx context.Context
	cancel, unhook := func() {}, func() bool { return false }
	if parent != nil {
		ctx, cancel = context.WithCancel(parent)
		unhook = context.AfterFunc(d.stop, cancel)
	}
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			unhook()
			cancel()
			d.leave()
		})
	}, nil
}

func (d *door) leave() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.active--
	if d.active == 0 && d.idle != nil {
		close(d.idle)
		d.idle = nil
	}
}

// DoorClosed tells whether the door is closed, its accesses ended or not.
func DoorClosed() bool {
	gate.mu.Lock()
	defer gate.mu.Unlock()
	return gate.closed
}

// CloseDoor closes the door: new accesses are refused, those that can stop are
// cancelled, and it returns once all have ended, or with the error of ctx;
// the door stays closed either way, and opened again meanwhile, an error.
func CloseDoor(ctx context.Context) error {
	return gate.close(ctx)
}

func (d *door) close(ctx context.Context) error {
	d.mu.Lock()
	d.shut()
	if d.active == 0 {
		d.mu.Unlock()
		return nil
	}
	if d.idle == nil {
		d.idle = make(chan struct{})
	}
	idle := d.idle
	d.mu.Unlock()
	select {
	case <-idle:
	case <-ctx.Done():
		return ctx.Err()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		return errReopened
	}
	return nil
}

// shut closes the door without waiting, with d.mu held.
func (d *door) shut() {
	if d.closed {
		return
	}
	d.closed = true
	d.cancel()
	_ = os.Setenv(envAside, "1")
}

// OpenDoor opens the door again, then runs what waited for it (Later).
func OpenDoor() {
	gate.open()
}

func (d *door) open() {
	d.mu.Lock()
	if !d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = false
	d.stop, d.cancel = context.WithCancel(context.Background())
	later := d.later
	d.later = map[any]func(){}
	_ = os.Unsetenv(envAside)
	d.mu.Unlock()
	for _, f := range later {
		go f()
	}
}

// SetAside closes the door of a window the interface started without
// waiting, its own accesses being short reads, or opens it again: as the
// state of the bars tells it.
func SetAside(aside bool) {
	if !aside {
		gate.open()
		return
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	gate.shut()
}

// Later runs f once the door opens again, once for key whatever the calls
// meanwhile; open, at once, apart.
func Later(key any, f func()) {
	gate.mu.Lock()
	if gate.closed {
		gate.later[key] = f
		gate.mu.Unlock()
		return
	}
	gate.mu.Unlock()
	go f()
}

// Kept writes a file of the space whose value its owner keeps in memory,
// through the door: closed, the last value waits, written at the opening.
// Its writes never hold the lock of the readers of the owner, only its own:
// Save is called with a version taken under that lock, the last one wins.
type Kept struct {
	// Write writes data in place of the file.
	Write func(data []byte) error
	// Name names the file in the journal.
	Name string

	mu sync.Mutex
	// done is the last version written or waiting; waiting, the value that
	// waits for the opening.
	done    uint64
	waiting []byte
	wait    bool
}

// Save writes data, the value at version; one newer already written or
// waiting, nothing. The door closed, it waits, without error.
func (k *Kept) Save(version uint64, data []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if version <= k.done {
		return nil
	}
	leave, err := Use()
	if err != nil {
		k.done, k.waiting, k.wait = version, data, true
		Later(k, k.flush)
		return nil
	}
	defer leave()
	if err := k.Write(data); err != nil {
		return err
	}
	k.done, k.waiting, k.wait = version, nil, false
	return nil
}

// flush writes the value that waited, at the opening.
func (k *Kept) flush() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.wait {
		return
	}
	leave, err := Use()
	if err != nil {
		Later(k, k.flush)
		return
	}
	defer leave()
	if err := k.Write(k.waiting); err != nil {
		// Kept waiting: the next change writes it all the same.
		log.Printf("%s: not written at the unlock: %v", k.Name, err)
		return
	}
	k.waiting, k.wait = nil, false
}
