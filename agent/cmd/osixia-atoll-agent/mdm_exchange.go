package main

import (
	"context"
	"errors"
	"log"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/contracts/mdmexchange"
)

// The regular exchange of a computer with its MDM (ARCHITECTURE.md 7.3,
// « Échange régulier »): when it takes place, here; what is said and what
// is done with the answer, in mdm_exchange_message.go and
// mdm_exchange_apply.go. The computer calls, never the MDM, and only while
// the space of a person is open. One goroutine makes the exchanges, one at
// a time; at rest, it waits for an event or for one timer.

const (
	// The time between two exchanges: what the MDM asks, within bounds.
	mdmInterval    = time.Hour
	mdmMinInterval = 15 * time.Minute
	mdmMaxInterval = 24 * time.Hour
	// mdmSpacing is the least between two exchanges, whoever asks.
	mdmSpacing = 30 * time.Second
	// mdmRetry is the wait after a failure, doubled at each other up to the
	// interval.
	mdmRetry = time.Minute
	// mdmMaxBusy bounds how long a busy MDM is left alone at its word.
	mdmMaxBusy = time.Hour
)

type mdmClient struct {
	transport mdmTransport
	policies  *policystore.Store
	// organizationDir keeps the organization file of the enrollment.
	organizationDir string
	identity        func() (*enrollment.Identity, error)
	sources         mdmStateSources
	// erasedGiven forgets the erased islets the MDM was told of.
	erasedGiven func([]envlist.Erased) error
	code        *adminRecovery
	journal     *secureJournal // nil without
	additions   *personAdditions
	asking      *assistance // nil without
	// applied puts in force the documents just installed.
	applied func()
	// searchUpdates brings the search of updates forward.
	searchUpdates func()
	// path is that of the file kept (mdmExchangeFile).
	path string

	wake chan struct{}
	// kept changes by keep alone, one change at a time (keeping), and is
	// read by keeps.
	keeping sync.Mutex
	mu      sync.Mutex
	kept    mdmExchangeFile
	// managed follows policies.Managed (next), which may wait for the disk.
	managed, open bool
	// asked: an exchange as soon as notBefore allows; byPerson, by Sync.
	asked, byPerson, running bool
	due, notBefore           time.Time
	interval                 time.Duration
	failures                 int
	problem                  mdmSyncProblem
	stop                     context.CancelFunc
	listeners                []func()
	// spaceMu orders the readings of the space (followSpace).
	spaceMu sync.Mutex
}

// openMDMClient completes c, its parts given, with what it kept at path.
// Unreadable, it starts again from nothing: the MDM gives the number to go
// on above, but the way to a former MDM is lost.
func openMDMClient(c *mdmClient) *mdmClient {
	kept, err := loadMDMExchange(c.path)
	if err != nil {
		log.Printf("MDM: what the exchanges keep does not read, started again: %v", err)
	}
	c.kept, c.interval, c.wake, c.managed = kept, mdmInterval, make(chan struct{}, 1), c.policies.Managed()
	return c
}

var _ mdmSyncer = (*mdmClient)(nil)

// Status tells how the exchanges go; running, as soon as the person asked.
func (c *mdmClient) Status() mdmSyncStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.managed {
		return mdmSyncStatus{}
	}
	s := mdmSyncStatus{Managed: true, Running: c.running || c.byPerson, Problem: c.problem}
	if c.kept.LastUnix > 0 {
		s.Last = time.Unix(c.kept.LastUnix, 0)
	}
	return s
}

// Changed registers f, told when Status changes; it must not wait.
func (c *mdmClient) Changed(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.listeners = append(c.listeners, f)
}

// Sync asks for an exchange for the person, as soon as the spacing allows,
// without waiting for it; nothing while no space is open, nor while a busy
// MDM asked to be left alone.
func (c *mdmClient) Sync() { c.ask(true) }

// codeUsed follows a use of the administrator code: the new one is to give.
func (c *mdmClient) codeUsed() { c.ask(false) }

// internetRestored follows the return of Internet access.
func (c *mdmClient) internetRestored() { c.ask(false) }

// networkChanged follows any change of network, on which an MDM may be
// reached without Internet: only after a failure.
func (c *mdmClient) networkChanged() {
	c.mu.Lock()
	failed := c.failures > 0
	c.mu.Unlock()
	if failed {
		c.ask(false)
	}
}

func (c *mdmClient) ask(person bool) {
	c.mu.Lock()
	if !c.managed || !c.open || person && time.Until(c.notBefore) > mdmSpacing {
		c.mu.Unlock()
		return
	}
	shown := person && !c.byPerson && !c.running
	c.asked, c.byPerson = true, c.byPerson || person
	c.mu.Unlock()
	c.moved()
	if shown {
		c.tell()
	}
}

// followSpace is spaceMoved for what open says now: read by one change at a
// time, so that one that read the space before it closed never opens the
// exchanges after.
func (c *mdmClient) followSpace(open func() bool) {
	c.spaceMu.Lock()
	defer c.spaceMu.Unlock()
	c.spaceMoved(open())
}

// spaceMoved follows the space of the person: opened, an exchange; closed,
// none, the one under way cut.
func (c *mdmClient) spaceMoved(open bool) {
	c.mu.Lock()
	if open == c.open {
		c.mu.Unlock()
		return
	}
	c.open, c.asked, c.byPerson = open, open, false
	if !open && c.stop != nil {
		c.stop()
	}
	c.mu.Unlock()
	c.moved()
}

func (c *mdmClient) moved() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// tell runs what Changed registered, mu not held.
func (c *mdmClient) tell() {
	c.mu.Lock()
	listeners := c.listeners
	c.mu.Unlock()
	for _, f := range listeners {
		f()
	}
}

// next is when the next exchange is due; false for none.
func (c *mdmClient) next() (time.Time, bool) {
	managed := c.policies.Managed()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.managed = managed
	if c.asked {
		return c.notBefore, managed && c.open
	}
	return c.due, managed && c.open
}

func (c *mdmClient) run(ctx context.Context) {
	for ctx.Err() == nil {
		var timer <-chan time.Time
		if at, ok := c.next(); ok {
			wait := time.Until(at)
			if wait <= 0 {
				c.once(ctx)
				continue
			}
			timer = time.After(wait)
		}
		select {
		case <-ctx.Done():
		case <-c.wake:
		case <-timer:
		}
	}
}

// once makes the exchanges due now, and draws when the next one is.
func (c *mdmClient) once(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.mu.Lock()
	if !c.open {
		c.mu.Unlock()
		return
	}
	c.running, c.asked, c.byPerson, c.stop = true, false, false, cancel
	c.mu.Unlock()
	c.tell()
	err := c.sync(ctx)
	cut := ctx.Err() != nil

	c.mu.Lock()
	c.running, c.stop = false, nil
	now := time.Now()
	c.notBefore = now.Add(mdmSpacing)
	switch {
	case err == nil:
		c.failures, c.problem = 0, mdmSyncNone
		c.due = now.Add(shifted(c.interval))
	case cut:
		// The space closed: nothing is known of the MDM.
		c.due = c.notBefore
	default:
		wait := c.interval
		if c.failures < 16 {
			wait = min(wait, mdmRetry<<c.failures)
		}
		c.failures++
		c.problem = mdmProblemOf(err)
		var busy mdmBusyError
		if errors.As(err, &busy) {
			c.notBefore = now.Add(min(max(busy.After, mdmSpacing), mdmMaxBusy))
			// Asked meanwhile, not shown under way as long.
			c.byPerson = false
		}
		c.due = now.Add(shifted(wait))
		if c.due.Before(c.notBefore) {
			c.due = c.notBefore
		}
	}
	c.mu.Unlock()
	if err != nil && !cut {
		log.Printf("MDM: exchange failed: %v", err)
	}
	c.tell()
}

// shifted adds up to a tenth to wait, at random, so that the computers of an
// organization do not call together.
func shifted(wait time.Duration) time.Duration { return wait + rand.N(wait/10) }

func mdmProblemOf(err error) mdmSyncProblem {
	for problem, causes := range map[mdmSyncProblem][]error{
		mdmSyncServer:     {errMDMServer, errMDMRefused, mdmexchange.ErrInvalid},
		mdmSyncClock:      {errMDMClock},
		mdmSyncEnrollment: {errMDMUnknown, enrollment.ErrKeyLost},
		mdmSyncRemoved:    {errMDMRemoved},
		mdmSyncVersion:    {errMDMVersion},
	} {
		for _, cause := range causes {
			if errors.Is(err, cause) {
				return problem
			}
		}
	}
	return mdmSyncUnreachable
}
