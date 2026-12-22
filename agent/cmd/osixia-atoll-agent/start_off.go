package main

import (
	"context"
	"log"
	"sync"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The start screen left alone (ARCHITECTURE.md 6.0.1, « Écran laissé
// seul »): on our ISO, with no Osixia Atoll session open, the computer turns
// off after the minutes of its configuration without a key or a click on
// the start screen, the last minute told there. The start screen only says
// it is used (ACTION_START_ACTIVITY); osixia-atoll-agent keeps the time and turns
// the computer off itself, as nobody is there (unattendedOff). It waits
// only once the start screen has spoken since the last session: a session
// lost from sight (logind away, osixia-atoll-agent restarted) never turns a
// computer in use off, the start screen being closed then. Nothing turns
// off during an enrollment with an organization (enrolling): from its
// beginning, while its response is awaited, after a restart, until the
// computer is handed over, turned off; the wait comes back at the next
// start. Accepted risk: an interface that keeps saying it is used keeps the
// computer on.

// startWarning is the last minute, told on the start screen.
const startWarning = time.Minute

type startScreenGuard struct {
	now   func() time.Time
	after func(time.Duration, func()) stopper
	// minutes is the wait of the configuration of the computer.
	minutes func() int
	// session tells whether an Osixia Atoll session is open (claimed).
	session func() bool
	// enrolling tells whether an enrollment with an organization is under
	// way (enrollment.Offline.Enrolling); nil, none.
	enrolling func() bool
	changed func()
	// shutdown turns the computer off, nobody being there
	// (unattendedOff.startScreen).
	shutdown func()

	mu      sync.Mutex
	waiting bool
	warning bool
	offAt   time.Time
	timer   stopper
	// revision makes a timer of a wait ended do nothing.
	revision uint64
}

func newStartScreenGuard(minutes func() int, session func() bool, changed func()) *startScreenGuard {
	return &startScreenGuard{now: time.Now, after: func(d time.Duration, f func()) stopper { return time.AfterFunc(d, f) },
		minutes: minutes, session: session, changed: changed}
}

// Activity is a key or a click on the start screen, or the start screen
// busy (the space moving into the vault, data taken in): the wait starts
// again, or holds while busy.
func (g *startScreenGuard) Activity(busy bool) {
	open, enrolling := g.session(), g.isEnrolling()
	g.mu.Lock()
	warned := g.warning
	switch {
	case open, busy, enrolling:
		g.stop()
	default:
		g.arm()
	}
	g.mu.Unlock()
	if warned {
		log.Printf("start screen: turning off cancelled")
		g.changed()
	}
}

// isEnrolling tells whether an enrollment holds the computer on.
func (g *startScreenGuard) isEnrolling() bool { return g.enrolling != nil && g.enrolling() }

// SessionOpened ends the wait: someone is in.
func (g *startScreenGuard) SessionOpened() {
	g.mu.Lock()
	warned := g.warning
	g.stop()
	g.mu.Unlock()
	if warned {
		g.changed()
	}
}

// Recheck starts a wait under way again, after a change of the
// configuration.
func (g *startScreenGuard) Recheck() {
	enrolling := g.isEnrolling()
	g.mu.Lock()
	warned := g.warning
	switch {
	case enrolling:
		g.stop()
	case g.waiting:
		g.arm()
	}
	g.mu.Unlock()
	if warned {
		g.changed()
	}
}

// arm starts the wait from now. The caller holds g.mu.
func (g *startScreenGuard) arm() {
	g.stop()
	wait := time.Duration(g.minutes()) * time.Minute
	g.waiting, g.offAt = true, g.now().Add(wait)
	revision := g.revision
	g.timer = g.after(max(wait-startWarning, 0), func() { g.warn(revision) })
}

// stop ends the wait. The caller holds g.mu.
func (g *startScreenGuard) stop() {
	g.revision++
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
	g.waiting, g.warning, g.offAt = false, false, time.Time{}
}

// warn starts the last minute.
func (g *startScreenGuard) warn(revision uint64) {
	open := g.session() || g.isEnrolling()
	g.mu.Lock()
	if revision != g.revision || !g.waiting {
		g.mu.Unlock()
		return
	}
	if open {
		g.stop()
		g.mu.Unlock()
		return
	}
	g.warning = true
	g.timer = g.after(max(g.offAt.Sub(g.now()), 0), func() { g.turnOff(revision) })
	g.mu.Unlock()
	log.Printf("start screen: left alone, turning off in %v", startWarning)
	g.changed()
}

// turnOff ends the last minute: osixia-atoll-agent turns the computer off.
func (g *startScreenGuard) turnOff(revision uint64) {
	open, enrolling := g.session(), g.isEnrolling()
	g.mu.Lock()
	if revision != g.revision || !g.warning || open {
		g.mu.Unlock()
		return
	}
	if enrolling {
		// Begun during the last minute: the wait ends, told.
		g.stop()
		g.mu.Unlock()
		g.changed()
		return
	}
	g.timer = nil
	shutdown := g.shutdown
	g.mu.Unlock()
	log.Printf("start screen: left alone, turning off")
	if shutdown != nil {
		shutdown()
	}
}

// OffAt is when the computer turns off during the last minute, Unix
// milliseconds; 0 otherwise.
func (g *startScreenGuard) OffAt() int64 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.warning {
		return 0
	}
	return g.offAt.UnixMilli()
}

// withStartScreenGuard takes the activity of the start screen, gives the
// last minute in every response, and starts a wait again when the
// configuration of the computer changes. g nil, out of our ISO: the action
// does nothing.
func withStartScreenGuard(call func(context.Context, *agentv1.Request) *agentv1.Response, g *startScreenGuard) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var response *agentv1.Response
		if r.Action == agentv1.Action_ACTION_START_ACTIVITY {
			if g != nil {
				g.Activity(r.StartBusy)
			}
			response = call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		} else if r.Action == agentv1.Action_ACTION_USE_ORGANIZATION_FILE && g != nil {
			// Busy while the export of the file is copied and its people
			// made, minutes for an export with images; the wait again after.
			g.Activity(true)
			response = call(ctx, r)
			g.Activity(false)
		} else {
			response = call(ctx, r)
			if g != nil && r.Action == agentv1.Action_ACTION_SET_COMPUTER && response.Error == "" {
				g.Recheck()
			}
		}
		response.StartOffAt = g.OffAt()
		return response
	}
}
