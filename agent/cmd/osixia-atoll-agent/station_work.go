package main

import (
	"context"
	"errors"
	"log"
	"os"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/vaultwork"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

var errStationWorkChanged = errors.New("Le verrouillage a changé pendant la préparation.")

// stationWorkAction tells the actions refused once the lock begins, the lid
// closed included, before they reach the vault, and waited for by the
// preparation of the lock when admitted before.
func stationWorkAction(action agentv1.Action) bool {
	if lockedActions[action] || isManagedBackupAction(action) {
		return true
	}
	switch action {
	case agentv1.Action_ACTION_MANAGED_ISLET_START, agentv1.Action_ACTION_MANAGED_ISLET_CREATE,
		agentv1.Action_ACTION_MANAGED_ISLET_RESET, agentv1.Action_ACTION_REMOVE_ISLET:
		return true
	// The work on the vault itself, and the files of the islets read on
	// it. Locked, a new code of unlocking comes by the recovery alone
	// (ARCHITECTURE.md 11.1.3); cancelling a change passes.
	case agentv1.Action_ACTION_CREATE_VAULT, agentv1.Action_ACTION_OPEN_VAULT,
		agentv1.Action_ACTION_CLOSE_VAULT,
		agentv1.Action_ACTION_AUTHORIZE_VAULT_CHANGE, agentv1.Action_ACTION_CHANGE_VAULT_SECRET,
		agentv1.Action_ACTION_MANAGED_ISLET_RESOURCES:
		return true
	// The erasing of the computer, which ends in its own shutdown.
	case agentv1.Action_ACTION_ERASE_COMPUTER:
		return true
	// The return to the version of the system before, which restarts the
	// computer.
	case agentv1.Action_ACTION_RETURN_SYSTEM:
		return true
	// The key of the computer for its own private network, and the one for
	// the enterprise networks.
	case agentv1.Action_ACTION_CHANGE_COMPUTER_VPN_KEY, agentv1.Action_ACTION_CHANGE_NETWORK_KEY:
		return true
	// The copies of the islets and of their disks, the memory sent to the
	// swap, the transfers of the policy and the people. Cancelling a
	// transfer passes.
	case agentv1.Action_ACTION_MANAGED_ISLET_FREEZE, agentv1.Action_ACTION_MANAGED_ISLET_COPY_FIRMWARE,
		agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION, agentv1.Action_ACTION_MANAGED_ISLET_EXPORT_STAGE,
		agentv1.Action_ACTION_MANAGED_ISLET_RESTORE, agentv1.Action_ACTION_MANAGED_ISLET_DISCARD_FROZEN,
		agentv1.Action_ACTION_MANAGED_ISLET_RECLAIM,
		agentv1.Action_ACTION_EXPORT_POLICY, agentv1.Action_ACTION_IMPORT_POLICY, agentv1.Action_ACTION_RECOVER_PENDING_IMPORT,
		agentv1.Action_ACTION_IMPORT_ORGANIZATION_FILE:
		return true
	}
	return false
}

// beginWork and the phase transition use the same mutex: a request either
// enters before locking and must finish, or is refused without touching the
// vault. The returned function covers the whole handler, not only its check.
func (l *stationLock) beginWork() (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.phase != agentv1.StationLock_PHASE_UNSPECIFIED {
		return nil, errStationLocked
	}
	if l.work == nil {
		l.work = make(map[chan struct{}]struct{})
	}
	done := make(chan struct{})
	l.work[done] = struct{}{}
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			delete(l.work, done)
			close(done)
			l.mu.Unlock()
		})
	}, nil
}

// waitWork waits for admitted handlers without cancelling disk transactions.
// It does not prove that an external worker has exited after a lost connection:
// the work lock of the service (workHold) proves it.
// A phase change invalidates this preparation, even if it locks again meanwhile.
func (l *stationLock) waitWork(ctx context.Context) error {
	l.mu.Lock()
	if l.phase == agentv1.StationLock_PHASE_UNSPECIFIED {
		l.mu.Unlock()
		return errNotLocked
	}
	revision := l.revision
	work := make([]<-chan struct{}, 0, len(l.work))
	for done := range l.work {
		work = append(work, done)
	}
	l.mu.Unlock()
	for _, done := range work {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.revision != revision {
		return errStationWorkChanged
	}
	return nil
}

// follow runs run after each call of the function it gives, apart: those
// that come while run runs fold into one run more, which reads the state
// itself and so ends on the last one.
func follow(ctx context.Context, run func()) func() {
	changed := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-changed:
			}
			run()
		}
	}()
	return func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
}

// workHold is the work lock of the space of the person (vaultwork), held
// exclusive while the computer is locked: obtained, no process of the vault
// service works on that space any more, a worker left behind by a lost
// connection or a request that waited included; held, the service refuses
// new work on it. Let go at the unlock and at the turning off, whose
// closing of the islets it must never hold back.
type workHold struct {
	dir string
	mu  sync.Mutex
	// person is whose lock file holds; generation changes at each release,
	// which drops an acquisition that was waiting meanwhile.
	person     string
	file       *os.File
	generation uint64
}

// acquire takes the lock of person, once every work on her space has ended;
// held already, at once.
func (h *workHold) acquire(ctx context.Context, person string) error {
	h.mu.Lock()
	if h.file != nil && h.person == person {
		h.mu.Unlock()
		return nil
	}
	h.drop()
	generation := h.generation
	h.mu.Unlock()
	f, err := vaultwork.Exclusive(ctx, h.dir, person)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.generation != generation {
		f.Close()
		return errStationWorkChanged
	}
	h.file, h.person = f, person
	return nil
}

// release lets the lock go, the service working again on the space.
func (h *workHold) release() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.drop()
}

// drop, with h.mu held.
func (h *workHold) drop() {
	h.generation++
	if h.file != nil {
		h.file.Close()
		h.file, h.person = nil, ""
	}
}

// One event-driven worker drains the operations and pauses settings access.
// Keeping it outside the lid callback lets a quick reopening cancel preparation
// immediately, instead of waiting for a backup or image copy to finish first.
// It waits for the end of the work as long as the computer stays locked, and
// tries again after a failure: the space is set aside (prepared) only once
// every islet is paused, confirmed, and the work lock obtained.
type stationPreparation struct {
	station    *stationLock
	person     func() string
	stopCopies func(context.Context, string) error
	// cancelTransfer cancels the transfer running, whose end is then
	// waited for like any work.
	cancelTransfer func()
	setPaused      func(bool)
	// confirmPause confirms every islet paused for the lock at revision,
	// pausing them again if needed (managedIslets.pause); nil without
	// islets, in tests.
	confirmPause func(ctx context.Context, revision uint64) error
	// hold is the work lock of the vault service; nil in tests without.
	hold *workHold
	// suspend has the vault suspended once the space is set aside, the
	// computer locked (vaults.Suspend, which does nothing without the
	// option); nil in tests without.
	suspend func(context.Context) error
	// forgetChange drops the change of the code of unlocking authorized
	// and not finished (vaults.ForgetChange); nil in tests without.
	forgetChange func(context.Context) error
	changed      chan struct{}
	mu           sync.Mutex
	cancel       context.CancelFunc
	// prepared: the space of the person set aside for the lock at
	// revision, with mu.
	prepared bool
	revision uint64
	// retry and retryMax are preparationRetry and preparationRetryMax.
	retry, retryMax time.Duration
	// late is the last lock, by revision, whose space was set aside
	// without the interface, told once.
	late uint64
}

// After a failure, the preparation tries again after preparationRetry,
// doubled each time up to preparationRetryMax, or at once at a change of the
// lock; the ends of the work it waits for wake it by themselves.
var (
	preparationRetry    = 5 * time.Second
	preparationRetryMax = time.Minute
)

func newStationPreparation(ctx context.Context, station *stationLock, person func() string,
	stopCopies func(context.Context, string) error, cancelTransfer func(), setPaused func(bool),
	confirmPause func(context.Context, uint64) error, hold *workHold, suspend, forgetChange func(context.Context) error,
) *stationPreparation {
	p := &stationPreparation{station: station, person: person, stopCopies: stopCopies, cancelTransfer: cancelTransfer, setPaused: setPaused,
		confirmPause: confirmPause, hold: hold, suspend: suspend, forgetChange: forgetChange, changed: make(chan struct{}, 1), retry: preparationRetry, retryMax: preparationRetryMax}
	go p.run(ctx)
	return p
}

// Prepared tells whether the space of the person is set aside for the lock
// of now: every islet paused, confirmed, the work on the vault ended and
// the service holding back any new one.
func (p *stationPreparation) Prepared() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.prepared && p.revision == p.station.revisionNow()
}

func (p *stationPreparation) notify() {
	// Unlocked or turning off, the lock goes at once: new work on the space
	// is admitted again, the closing of the islets never held back.
	if phase := p.station.phaseNow(); p.hold != nil && (phase == agentv1.StationLock_PHASE_UNSPECIFIED || phase == agentv1.StationLock_PHASE_OFF) {
		p.hold.release()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prepared = false
	if p.cancel != nil {
		p.cancel()
	}
	select {
	case p.changed <- struct{}{}:
	default:
	}
}

func (p *stationPreparation) run(ctx context.Context) {
	var retry time.Duration
	for {
		var again <-chan time.Time
		var timer *time.Timer
		if retry > 0 {
			timer = time.NewTimer(retry)
			again = timer.C
		}
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-p.changed:
		case <-again:
		}
		if timer != nil {
			timer.Stop()
		}
		p.mu.Lock()
		attempt, cancel := context.WithCancel(ctx)
		p.cancel = cancel
		p.mu.Unlock()
		err := p.prepare(attempt)
		cancel()
		p.mu.Lock()
		p.cancel = nil
		p.mu.Unlock()
		switch {
		case err == nil, ctx.Err() != nil,
			// A change of the lock follows, which runs it again.
			errors.Is(err, context.Canceled), errors.Is(err, errStationWorkChanged), errors.Is(err, errNotLocked):
			retry = 0
		default:
			retry = min(max(2*retry, p.retry), p.retryMax)
			log.Printf("lock: space of the person not set aside yet, tried again in %s: %v", retry, err)
		}
	}
}

func (p *stationPreparation) forgetPending(ctx context.Context) error {
	if p.forgetChange == nil {
		return nil
	}
	return p.forgetChange(ctx)
}

func (p *stationPreparation) prepare(ctx context.Context) error {
	p.station.mu.Lock()
	phase, revision := p.station.phase, p.station.revision
	p.station.mu.Unlock()
	if phase == agentv1.StationLock_PHASE_UNSPECIFIED || phase == agentv1.StationLock_PHASE_OFF {
		if p.hold != nil {
			p.hold.release()
		}
		// Turning off, the islets close: the settings stay as they are.
		if phase == agentv1.StationLock_PHASE_UNSPECIFIED {
			p.setPaused(false)
		}
		return nil
	}
	owner := p.person()
	// A transfer is cancelled rather than waited for: it could last.
	if p.cancelTransfer != nil {
		p.cancelTransfer()
	}
	// At once, whatever work is waited for below.
	if err := p.forgetPending(ctx); err != nil {
		return err
	}
	// The ends of the requests and of the copies wake the preparation: it
	// waits for them as long as the computer stays locked.
	if err := p.station.waitWork(ctx); err != nil {
		return err
	}
	// Again: a check admitted before the lock may have authorized one.
	if err := p.forgetPending(ctx); err != nil {
		return err
	}
	if err := p.stopCopies(ctx, owner); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Never set aside before every islet is paused, confirmed by libvirt.
	if p.confirmPause != nil {
		confirm, cancel := context.WithTimeout(ctx, agentipc.SlowRequestTime)
		err := p.confirmPause(confirm, revision)
		cancel()
		if err != nil {
			return err
		}
	}
	// The interface lets the space go, its own accesses ended; waited for a
	// little only, the security not depending on it.
	if err := p.station.waitReleased(ctx, revision); errors.Is(err, errInterfaceLate) {
		p.mu.Lock()
		told := p.late == revision
		p.late = revision
		p.mu.Unlock()
		if !told {
			log.Printf("lock: the interface did not let the space of the person go in time, set aside all the same")
		}
	} else if err != nil {
		return err
	}
	// The proof that the work of the vault service has ended, its workers
	// and their programs included, whatever became of their requests.
	if p.hold != nil {
		if err := p.hold.acquire(ctx, owner); err != nil {
			return err
		}
	}
	p.station.mu.Lock()
	same := p.station.revision == revision
	p.station.mu.Unlock()
	if !same || p.person() != owner {
		return errStationWorkChanged
	}
	p.setPaused(true)
	// Locked, not only the lid closed, the key of the vault leaves the
	// memory, osixia-atoll-agent's own reading of the space paused first: only the
	// code of unlocking gives it back. Not set aside until it has; a
	// failure is tried again, the space left open meanwhile.
	if p.suspend != nil && phase == agentv1.StationLock_PHASE_LOCKED {
		if err := p.suspend(ctx); err != nil {
			return err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.station.revisionNow() != revision {
		return errStationWorkChanged
	}
	newly := !p.prepared || p.revision != revision
	if newly {
		log.Printf("lock: space of the person set aside")
	}
	p.prepared, p.revision = true, revision
	if newly {
		// Told apart: the state reads Prepared, under p.mu.
		go p.station.setAsideNow()
	}
	return nil
}
