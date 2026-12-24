package main

import (
	"errors"
	"log"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/isletupdate"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The delay to restart in once an update of the system is ready
// (ARCHITECTURE.md 13.3, « Délai pour redémarrer »): past the days the
// configuration of the computer gives, no islet that is off opens until the
// computer restarts. Nothing closes nor restarts by itself, and only a
// version the next start tries counts: never one still downloaded or
// prepared, nor one whose trial failed.

// errRestartNeeded refuses to open an islet that is off.
var errRestartNeeded = errors.New("Redémarrez cet ordinateur pour installer sa mise à jour : aucun îlot ne peut s’ouvrir avant.")

// restartSoon is how long before the end the person is told more visibly.
const restartSoon = 24 * time.Hour

// currentBoot tells this start of the computer from the others, read once.
var currentBoot = sync.OnceValue(bootID)

type systemInstall struct {
	state    *isletupdate.State
	computer func() policy.Computer
	// published tells whether the next start tries the version (trialPublished).
	published func(isletupdate.Boot) bool
	boot      func() string
	now       func() time.Time
	// changed tells the interface to read the state again.
	changed func()

	mu sync.Mutex
	// timer wakes once, at next, the next change with time alone.
	timer *time.Timer
	next  time.Time
	// told: a delay was given, which the clock set may change.
	told bool
}

func newSystemInstall(state *isletupdate.State, computer func() policy.Computer, changed func()) *systemInstall {
	return &systemInstall{state: state, computer: computer, published: trialPublished, boot: currentBoot, now: time.Now, changed: changed}
}

// State is the delay now, nil without one.
func (s *systemInstall) State() *agentv1.SystemInstall {
	if s == nil {
		return nil
	}
	out, _ := s.read()
	return out
}

func (s *systemInstall) read() (*agentv1.SystemInstall, string) {
	days := s.computer().InstallDays()
	b := s.state.Boot()
	// Published in an earlier start, the restart asked took place without
	// trying it: asking for another would never end.
	// Nor does a return to the version before, asked by the administrator, count.
	if days == 0 || !b.Trial() || b.From != "" || b.ReadyUnix == 0 || b.ReadyBoot == "" || b.ReadyBoot != s.boot() || !s.published(b) {
		s.wakeAt(false, time.Time{}, time.Time{})
		return nil, ""
	}
	now := s.now()
	if now.Unix() < b.ReadyUnix {
		if err := s.state.ClockBack(now); err != nil {
			log.Printf("system update: delay to restart not moved with the clock: %v", err)
		}
		b.ReadyUnix = now.Unix()
	}
	until := time.Unix(b.ReadyUnix, 0).Add(time.Duration(days) * 24 * time.Hour)
	out := &agentv1.SystemInstall{UntilUnix: until.Unix(), Soon: !now.Before(until.Add(-restartSoon)), Blocked: !now.Before(until)}
	switch {
	case out.Blocked:
		s.wakeAt(true, now, time.Time{})
	case out.Soon:
		s.wakeAt(true, now, until)
	default:
		s.wakeAt(true, now, until.Add(-restartSoon))
	}
	return out, b.Version
}

// refuses gives why no islet that is off opens now, nil when they do.
func (s *systemInstall) refuses() error {
	if s == nil {
		return nil
	}
	out, version := s.read()
	if !out.GetBlocked() {
		return nil
	}
	auditRestartNeeded(version)
	return errRestartNeeded
}

// wakeAt has the interface told once at next, zero for never, and keeps
// whether a delay runs (told); the same
// moment asked again changes nothing.
func (s *systemInstall) wakeAt(told bool, now, next time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.told = told
	if next.Equal(s.next) {
		return
	}
	s.next = next
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	if !next.IsZero() {
		s.timer = time.AfterFunc(next.Sub(now), s.wake)
	}
}

// wake has the state read again, at the end of the timer or once the clock
// was set: the timer counts the time that passes, not the date.
func (s *systemInstall) wake() {
	if s == nil {
		return
	}
	s.mu.Lock()
	told := s.told
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.next = time.Time{}
	s.mu.Unlock()
	if told {
		s.changed()
	}
}
