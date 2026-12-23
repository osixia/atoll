package main

import (
	"context"
	"errors"
	"log"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// An islet that came with the policy and that a new policy no longer
// imposes stays when its person may add and remove islets, hers from then
// on; it leaves at once, with its files, when she only has those imposed
// (ARCHITECTURE.md 8.5). One a new policy refuses leaves the same way,
// even added by its person. Noted before the policy is written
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
		var ids, keep []string
		for _, e := range trusted.Entries() {
			if !e.Islet || e.Person != c.Person {
				continue
			}
			switch lifted := e.Imposed && slices.Contains(c.Lifted, e.Instance); {
			case slices.Contains(c.Forbidden, namedEntry(e)) || lifted && c.Next.IsletChangesRefused():
				ids = append(ids, e.ID)
			case lifted:
				keep = append(keep, e.ID)
			}
		}
		if len(ids)+len(keep) == 0 {
			return func() {}, nil
		}
		by := envlist.ByAdministrator
		if c.Organization {
			by = envlist.ByOrganization
		}
		if len(ids) == 0 {
			return trusted.Lift(c.Person, by, nil, keep)
		}
		if !c.Confirmed {
			return nil, errWithdrawalUnconfirmed
		}
		undo, err := trusted.Lift(c.Person, by, ids, keep)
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

// namedEntry names the islet of e as a policy does, by its verified image.
func namedEntry(e envlist.Entry) policy.Named {
	return policy.NamedIslet(e.ID, e.Instance, e.Publisher, e.PublisherIslet, true)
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
	// confirm checks the mark again before closing (islets.confirmWithdrawal).
	confirm func(string) (envlist.Entry, bool, error)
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
	// waits is what each withdrawal tried waits for, for the MDM.
	mu    sync.Mutex
	waits map[string]mdmreportv1.WithdrawalWait
}

// waitsFor tells the MDM what the withdrawal of the islet id of person
// waits for (ARCHITECTURE.md 7.3).
func (w *withdrawals) waitsFor(id, person string) mdmreportv1.WithdrawalWait {
	w.mu.Lock()
	waits := w.waits[id]
	w.mu.Unlock()
	if waits == mdmreportv1.WithdrawalWait_WITHDRAWAL_WAIT_UNSPECIFIED && (person != w.person() || !w.open()) {
		return mdmreportv1.WithdrawalWait_WITHDRAWAL_WAIT_SPACE
	}
	return waits
}

func (w *withdrawals) wait(id string, waits mdmreportv1.WithdrawalWait) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if waits == mdmreportv1.WithdrawalWait_WITHDRAWAL_WAIT_UNSPECIFIED {
		delete(w.waits, id)
		return
	}
	if w.waits == nil {
		w.waits = map[string]mdmreportv1.WithdrawalWait{}
	}
	w.waits[id] = waits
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
		err := w.settle(ctx, e.ID)
		waits := mdmreportv1.WithdrawalWait_WITHDRAWAL_WAIT_UNSPECIFIED
		if err != nil && !errors.Is(err, errStationLocked) && ctx.Err() == nil {
			log.Printf("islets: %s not withdrawn yet: %v", e.ID, err)
			waits = mdmreportv1.WithdrawalWait_WITHDRAWAL_WAIT_RETRY
			done = false
		}
		w.wait(e.ID, waits)
	}
	return done
}

func (w *withdrawals) settle(ctx context.Context, id string) error {
	entry, _, err := w.confirm(id)
	if err != nil {
		return err
	}
	if entry.Withdraw == "" {
		w.changed()
		return nil
	}
	if !w.open() {
		return nil
	}
	w.wait(id, mdmreportv1.WithdrawalWait_WITHDRAWAL_WAIT_CLOSING)
	if err := w.close(ctx, id); err != nil {
		return err
	}
	w.wait(id, mdmreportv1.WithdrawalWait_WITHDRAWAL_WAIT_UNSPECIFIED)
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

// confirmWithdrawal returns the marked entry and whether it is forbidden.
// Read the entry and settle its mark under the same policy lock as
// recordLifted: a newer withdrawal must never be cleared by a stale check.
// Repeat this before erasing, without holding the store lock while closing
// the islet or removing files.
func (s *islets) confirmWithdrawal(id string) (envlist.Entry, bool, error) {
	var entry envlist.Entry
	var forbidden bool
	person := s.person()
	err := s.withPresence(person, func(p policy.Policy) error {
		e, ok := s.entry(id)
		if !ok || !e.Islet || e.Person != person || e.Withdraw == "" {
			return nil
		}
		imposed := p.RequiresKey(e.Instance)
		forbidden = p.Refused(namedEntry(e))
		if forbidden || e.Imposed && !imposed && p.IsletChangesRefused() {
			entry = e
			return nil
		}
		if err := s.trusted.KeepWithdrawn(id, e.Imposed && imposed); err != nil {
			return err
		}
		log.Printf("islets: %s no longer withdrawn, the policy in force keeps it", id)
		return nil
	})
	return entry, forbidden, err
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
	entry, forbidden, err := s.confirmWithdrawal(id)
	if err != nil {
		return err
	}
	if entry.Withdraw == "" {
		return errWithdrawalOff
	}
	if err := s.erase(ctx, entry, func(id string) error {
		var told time.Time
		if s.managedByMDM != nil && s.managedByMDM() {
			told = time.Now()
		}
		return s.trusted.RemoveWithdrawn(id, forbidden, told)
	}); err != nil {
		return err
	}
	log.Printf("islet-withdrawn id=%s for=%s by=%s", id, entry.Person, entry.Withdraw)
	return nil
}

// withdrawalsOf gives the interface the islets of person being withdrawn,
// then those erased she has not seen yet.
func withdrawalsOf(trusted *envlist.List, person string) (out []*agentv1.IsletWithdrawal, byPolicy []string) {
	for _, e := range trusted.Entries() {
		if !e.Islet || person == "" || e.Person != person {
			continue
		}
		if e.Imposed {
			byPolicy = append(byPolicy, e.ID)
		}
		if e.Withdraw != "" {
			out = append(out, &agentv1.IsletWithdrawal{Environment: e.ID, Organization: e.Withdraw == envlist.ByOrganization})
		}
	}
	for _, w := range trusted.Withdrawn(person) {
		out = append(out, &agentv1.IsletWithdrawal{Environment: w.ID, Organization: w.SetBy == envlist.ByOrganization, Removed: true})
	}
	return out, byPolicy
}
