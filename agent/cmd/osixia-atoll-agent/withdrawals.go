package main

import (
	"context"
	"errors"
	"log"
	"slices"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// An islet that came with the policy and that a new policy no longer
// imposes stays when its person may add and remove islets, hers from then
// on; it leaves at once, with its files, when she only has those imposed
// (ARCHITECTURE.md 8.5). Noted before the policy is written
// (envlist.List.Lift), it no longer opens; erased here, for the person
// open, at once or at the next opening of her space.

var (
	errIsletWithdrawn = errors.New("Cet îlot est en cours de retrait : il ne s’ouvre plus.")
	// errWithdrawalUnconfirmed refuses a policy of the administrator that
	// would erase islets without their having been told so.
	errWithdrawalUnconfirmed = errors.New("Ce changement effacerait des îlots et leurs fichiers : confirmez-le d’abord.")
	errWithdrawalOff         = errors.New("the islet is no longer to withdraw")
)

// recordLifted notes what the policy of c lifts, for the islets that came
// with the policy alone. An archipelago opened again is no exception:
// those its administrator had put in it, added by hand, never came so.
func recordLifted(trusted *envlist.List, wake func()) func(policystore.PresenceChange) (func(), error) {
	return func(c policystore.PresenceChange) (func(), error) {
		var ids []string
		for _, e := range trusted.Entries() {
			if e.Islet && e.Imposed && e.Person == c.Person && slices.Contains(c.Lifted, e.Instance) {
				ids = append(ids, e.ID)
			}
		}
		if len(ids) == 0 {
			return func() {}, nil
		}
		by := envlist.ByAdministrator
		if c.Organization {
			by = envlist.ByOrganization
		}
		if !c.Next.IsletChangesRefused() {
			return trusted.Lift(c.Person, by, nil, ids)
		}
		if !c.Confirmed {
			return nil, errWithdrawalUnconfirmed
		}
		undo, err := trusted.Lift(c.Person, by, ids, nil)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			log.Printf("islet-withdrawal id=%s for=%s by=%s%s", id, c.Person, by, imputedTo(by))
		}
		// It waits for the lock of the store, so for the policy written.
		wake()
		return undo, nil
	}
}

// imputedTo is the imputation of a change of the administrator; none for
// one of the MDM.
func imputedTo(by string) string {
	if by == envlist.ByAdministrator {
		return imputed()
	}
	return ""
}

// The withdrawal of an islet is tried again after withdrawalRetry, doubled
// each time up to withdrawalRetryMax, as long as its person is there.
var (
	withdrawalRetry    = 15 * time.Second
	withdrawalRetryMax = 10 * time.Minute
)

// withdrawals erases the islets the policy withdrew, one at a time.
type withdrawals struct {
	trusted *envlist.List
	person  func() string
	// open tells whether the space of the person is open.
	open func() bool
	// policy is that in force for a person.
	policy func(string) policy.Policy
	// work admits a work on the space, as a request, refused locked
	// (stationLock.beginWork).
	work func() (func(), error)
	// close stops the islet as its closing time says, and returns once it
	// is off; erase forgets it everywhere.
	close   func(context.Context, string) error
	erase   func(context.Context, string) error
	changed func()
	woken   chan struct{}
	// read tells that what the space of the person holds was read since it
	// opened (personalSpace.reload): nothing is forgotten in it before.
	read atomic.Bool
}

func newWithdrawals() *withdrawals { return &withdrawals{woken: make(chan struct{}, 1)} }

// wake has the islets to withdraw looked at; safe under any lock.
func (w *withdrawals) wake() {
	select {
	case w.woken <- struct{}{}:
	default:
	}
}

// reload, once everything else has read the space f, takes up what waited
// for it.
func (w *withdrawals) reload(f personaldir.Files) {
	_, closed := f.(personaldir.Closed)
	w.read.Store(!closed)
	w.wake()
}

func (w *withdrawals) run(ctx context.Context) {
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
		case <-w.woken:
			retry = 0
		case <-again:
		}
		if timer != nil {
			timer.Stop()
		}
		if ctx.Err() != nil {
			return
		}
		if w.pass(ctx) {
			retry = 0
		} else {
			retry = min(max(2*retry, withdrawalRetry), withdrawalRetryMax)
		}
	}
}

// pass erases what may be now; false when something failed, to try again.
// What waits for the space or the unlock is woken by them.
func (w *withdrawals) pass(ctx context.Context) bool {
	done := true
	for _, e := range w.trusted.Entries() {
		if e.Withdraw == "" || e.Person == "" || e.Person != w.person() {
			continue
		}
		if err := w.settle(ctx, e.ID); err != nil {
			if !errors.Is(err, errStationLocked) && ctx.Err() == nil {
				log.Printf("islets: %s not withdrawn yet: %v", e.ID, err)
				done = false
			}
		}
	}
	return done
}

func (w *withdrawals) settle(ctx context.Context, id string) error {
	withdrawing, err := w.confirm(id)
	if err != nil {
		return err
	}
	if !withdrawing {
		w.changed()
		return nil
	}
	if !w.open() {
		return nil
	}
	if err := w.close(ctx, id); err != nil {
		return err
	}
	done, err := w.work()
	if err != nil {
		return err
	}
	defer done()
	if !w.open() {
		return nil
	}
	defer w.changed()
	if err := w.erase(ctx, id); err != nil && !errors.Is(err, errWithdrawalOff) {
		return err
	}
	return nil
}

// confirm reads the policy in force again: a policy that could not be
// written, or another since, keeps the islet.
func (w *withdrawals) confirm(id string) (bool, error) {
	for _, e := range w.trusted.Entries() {
		if e.ID == id {
			return confirmWithdrawal(w.trusted, e, w.policy(e.Person))
		}
	}
	return false, nil
}

func confirmWithdrawal(trusted *envlist.List, e envlist.Entry, p policy.Policy) (bool, error) {
	if !e.Islet || !e.Imposed || e.Withdraw == "" {
		return false, nil
	}
	imposed := p.RequiresKey(e.Instance)
	refused := p.Refused(policy.Named{Key: e.Instance, Image: p.Islets[e.Instance].Image})
	if !imposed && !refused && p.IsletChangesRefused() {
		return true, nil
	}
	log.Printf("islets: %s no longer withdrawn, the policy in force keeps it", e.ID)
	return false, trusted.KeepWithdrawn(e.ID, imposed || refused)
}

// closeWithdrawn stops the islet id as at its closing, in its time, and
// returns once it is off. Locked, it is left paused as it is, the closing
// going on at the unlock.
func (m *managedIslets) closeWithdrawn(ctx context.Context, station *stationLock, id string, limit time.Duration) error {
	d := m.registered(id)
	if d == nil || !d.ready.Load() {
		// Its removal confirms that it is off, or fails.
		return nil
	}
	var asked time.Time
	deadline := time.Now().Add(limit)
	for {
		done, err := station.beginWork()
		if err != nil {
			return err
		}
		off, err := m.closeStep(ctx, station, id, d, &asked, func() time.Time { return deadline })
		done()
		if err != nil || off {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(closePoll):
		}
	}
}

// removeWithdrawn is remove for an islet the policy withdrew, whatever the
// administrator mode and isletChanges: never another.
func (s *islets) removeWithdrawn(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entry(id)
	if !ok || s.person == nil || entry.Person != s.person() || s.applied == nil {
		return errWithdrawalOff
	}
	withdrawing, err := confirmWithdrawal(s.trusted, entry, s.applied())
	if err != nil {
		return err
	}
	if !withdrawing {
		return errWithdrawalOff
	}
	if err := s.erase(ctx, entry, s.trusted.RemoveWithdrawn); err != nil {
		return err
	}
	log.Printf("islet-withdrawn id=%s for=%s by=%s", id, entry.Person, entry.Withdraw)
	return nil
}

// withdrawalsOf gives the interface the islets of person being withdrawn,
// then those erased she has not seen yet.
func withdrawalsOf(trusted *envlist.List, person string) (out []*agentv1.IsletWithdrawal, byPolicy []string) {
	for _, e := range trusted.Entries() {
		if !e.Islet || person == "" || e.Person != person || !e.Imposed {
			continue
		}
		byPolicy = append(byPolicy, e.ID)
		if e.Withdraw != "" {
			out = append(out, &agentv1.IsletWithdrawal{Environment: e.ID, Organization: e.Withdraw == envlist.ByOrganization})
		}
	}
	for _, w := range trusted.Withdrawn(person) {
		out = append(out, &agentv1.IsletWithdrawal{Environment: w.ID, Organization: w.SetBy == envlist.ByOrganization, Removed: true})
	}
	return out, byPolicy
}
