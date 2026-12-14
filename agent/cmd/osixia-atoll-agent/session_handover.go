package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The services of our ISO (system-builder, session.go): the start window,
// and the session of a person, its instance the number of her account.
const (
	startWindowUnit = "osixia-atoll-start.service"
	sessionUnitName = "osixia-atoll-session@%d.service"
	// sessionShownTime bounds the passage to the session: the session
	// registered by logind, then on the screen.
	sessionShownTime = 30 * time.Second
)

// sessionSeat is what the passage needs of logind (logind.Seat).
type sessionSeat interface {
	SessionOf(ctx context.Context, uid uint32) (dbus.ObjectPath, error)
	ActiveIs(session dbus.ObjectPath) (bool, error)
	Activate(ctx context.Context, session dbus.ObjectPath) error
	Wait(ctx context.Context) bool
}

// sessionHandover opens, on our ISO, the session of the person once her
// space is open, her vault opened or she admitted without one, and her first
// start over (ARCHITECTURE.md 2.1, 6.0.1): her home emptied once per start, the service of
// her session started under her account on another virtual terminal while
// the window stays shown; the window stopped only once the session is on
// the screen. Once: from then on, the start window is served nothing.
type sessionHandover struct {
	started atomic.Bool
	seat    sessionSeat
	person  func() string
	account func() (servedAccount, bool)
	// ready tells the space of the person open, and she let in.
	ready func() bool
	// welcomed tells her first start over (StartChoice.welcomed): before,
	// the window still has its welcome, her code or its refusal to ask; a
	// space in clear is open from the start on a new computer. It only
	// holds the session back, never opens it.
	welcomed func() bool
	// fresh empties the home of the account once per start (ensureFreshHome).
	fresh       func(ctx context.Context, person string, uid int) error
	start, stop func(ctx context.Context, unit string) error
	// wait is between two looks at the screen, without a signal of logind.
	wait time.Duration
}

// after serves call, then opens the session when the request opened the
// space of the person.
func (h *sessionHandover) after(ctx context.Context, call func(context.Context, *agentv1.Request) *agentv1.Response) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(c context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(c, r)
		h.maybe(ctx)
		return response
	}
}

// maybe opens the session once the space of the person is open and her
// first start over, once.
func (h *sessionHandover) maybe(ctx context.Context) {
	if h.started.Load() || !h.ready() || !h.welcomed() {
		return
	}
	a, bound := h.account()
	person := h.person()
	if !bound || person == "" || !h.started.CompareAndSwap(false, true) {
		return
	}
	go func() {
		if err := h.run(ctx, person, a); err != nil {
			log.Printf("session of the person: %v", err)
		}
	}()
}

// run passes the screen to the session of person. Failed before her session
// starts, the window is served again; after, the session stays, the window
// with it.
func (h *sessionHandover) run(ctx context.Context, person string, a servedAccount) error {
	if a.uid < personUIDFirst || a.uid > personUIDLast {
		return fmt.Errorf("account %d is no person's", a.uid)
	}
	if err := h.fresh(ctx, person, a.uid); err != nil {
		h.started.Store(false)
		return fmt.Errorf("home not emptied: %w", err)
	}
	unit := fmt.Sprintf(sessionUnitName, a.uid)
	if err := h.start(ctx, unit); err != nil {
		h.started.Store(false)
		return fmt.Errorf("%s: %w", unit, err)
	}
	shown, cancel := context.WithTimeout(ctx, sessionShownTime)
	defer cancel()
	if err := h.show(shown, a.uid32()); err != nil {
		return fmt.Errorf("session not on the screen, the window kept: %w", err)
	}
	return h.stop(ctx, startWindowUnit)
}

// show waits for the session of uid, brings it to the screen and waits for
// it there.
func (h *sessionHandover) show(ctx context.Context, uid uint32) error {
	var session dbus.ObjectPath
	asked := false
	for {
		if session == "" || session == "/" {
			var err error
			if session, err = h.seat.SessionOf(ctx, uid); err != nil {
				return err
			}
		}
		if session != "" && session != "/" {
			if active, err := h.seat.ActiveIs(session); err == nil && active {
				return nil
			}
			if !asked {
				if err := h.seat.Activate(ctx, session); err != nil {
					return err
				}
				asked = true
			}
		}
		look, cancel := context.WithTimeout(ctx, h.wait)
		h.seat.Wait(look)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

// resume, at a start of osixia-atoll-agent, finds the session of a person
// already open: hers is chosen again, and the window is served nothing.
func (h *sessionHandover) resume(ctx context.Context, people *persons, choose func(id string) error) error {
	for id, uid := range people.accountsByPerson() {
		session, err := h.seat.SessionOf(ctx, uint32(uid))
		if err != nil {
			return err
		}
		if session == "" || session == "/" {
			continue
		}
		h.started.Store(true)
		if current := people.Current(); current != "" && current != id {
			return errors.New("the session open is not of the person of this start")
		}
		return choose(id)
	}
	return nil
}

// accountsByPerson are the accounts of the people, by person.
func (p *persons) accountsByPerson() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	accounts := map[string]int{}
	for _, e := range p.f.People {
		if e.UID != 0 {
			accounts[e.ID] = e.UID
		}
	}
	return accounts
}
