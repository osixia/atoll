package desktop

import (
	"context"
	"errors"
	"github.com/osixia/atoll/contracts/policy"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/personal"
	"github.com/osixia/atoll/ui/internal/station"
)

// The lock of the computer (ARCHITECTURE.md 11.1.3) belongs to osixia-atoll-agent:
// its timers, the code that ends it. The interface pauses the islets and
// shows them again, shows the locked screen, and turns the computer off at
// its end (limit, 11.1.3).

// agentStation is the station of the computer with osixia-atoll-agent: the lock is
// its, turning off and restarting the computer's.
type agentStation struct {
	station.Host
	agent *agentclient.Client
}

func (s agentStation) Lock() error {
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	return s.agent.Lock(ctx)
}

// Resume does nothing: only the code of unlocking ends the lock (Unlock).
func (s agentStation) Resume() error { return nil }

func (s agentStation) LockState() station.Lock {
	l := s.agent.StationLock()
	lock := station.Lock{Phase: l.Phase, OffMinutes: l.OffMinutes, SetAside: l.SpaceSetAside,
		IdleMinutes: l.IdleMinutes, StayAwakeUntil: l.StayAwakeUntil, StayAwakeMinutes: l.StayAwakeMinutes,
		PublicMode: l.PublicMode, PublicAutomatic: l.PublicAutomatic, Public: l.Public, PublicChosen: l.PublicChosen, PublicForced: l.PublicForced, HasLid: l.HasLid}
	for _, d := range l.Delays {
		lock.Delays = append(lock.Delays, station.LockDelay{Name: d.Name, Minutes: d.Minutes, Most: d.Most, Limited: d.Limited,
			PublicMinutes: d.PublicMinutes, PublicMost: d.PublicMost, PublicLimited: d.PublicLimited, Choices: policy.LockDelay(d.Name).Choices()})
	}
	switch l.Phase {
	case station.PhasePaused:
		lock.Deadline = l.LockedAt
	case station.PhaseLocked:
		lock.Deadline = l.OffAt
	}
	if lock.Deadline > 0 {
		lock.GraceMinutes = int(time.Until(time.UnixMilli(lock.Deadline)).Round(time.Minute).Minutes())
	}
	return lock
}

// lockState is the lock, with when the policy of the person puts her in a
// public place, for the administrator mode.
func (a *App) lockState() station.Lock {
	lock := a.Station.LockState()
	p := a.policy()
	for i := range lock.Delays {
		delay := &lock.Delays[i]
		d := policy.LockDelay(delay.Name)
		if !d.Known() {
			continue
		}
		delay.PolicyMinutes = policyDelay(&p, d, false)
		delay.PublicPolicyMinutes = policyDelay(&p, d, true)
	}
	lock.PublicPolicy = p.PublicMode("")
	lock.PublicImposed = p.PublicModeLocked()
	return lock
}

// policyDelay leaves the personal choice out, even when shorter than the limit.
func policyDelay(p *policy.Policy, d policy.LockDelay, public bool) int {
	return policy.ResolveLockDelay(d, public, *p.LockDelaySetting(d, public), 0, false).Minutes
}

// followLock follows the lock osixia-atoll-agent tells: locked or paused, the
// islets pause and their screens close; unlocked, they come back; at the
// end of the lock, the computer turns off.
func (a *App) followLock() bool {
	if a.Agent == nil {
		return false
	}
	phase := a.Agent.StationLock().Phase
	a.mu.Lock()
	previous := a.lockPhase
	a.lockPhase = phase
	ctx := a.ctx
	if phase == previous || ctx == nil {
		a.mu.Unlock()
		return false
	}
	pending := a.lockWork
	done := make(chan struct{})
	a.lockWork = done
	a.mu.Unlock()
	go func() {
		defer close(done)
		if pending != nil {
			select {
			case <-pending:
			case <-ctx.Done():
				return
			}
		}
		log.Printf("lock: %q, then %q", previous, phase)
		switch {
		case phase != station.PhaseNone && previous == station.PhaseNone:
			if err := a.Environments.Lock(ctx); err != nil {
				log.Printf("lock: islet pause incomplete: %v", err)
			}
			a.mu.Lock()
			a.lockOpenedFull = !(a.visible && a.view == ViewFull)
			a.mu.Unlock()
			a.show(ViewFull)
		case phase == station.PhaseNone:
			a.Environments.Unlock(ctx)
			// The window the lock opened goes away with it: the islets come
			// back as they were; one open before the lock stays.
			a.mu.Lock()
			opened := a.lockOpenedFull
			a.lockOpenedFull = false
			a.mu.Unlock()
			if opened {
				a.hide()
			}
		}
		a.publishAll()
	}()
	a.publishAll()
	return true
}

// spaceDoor follows the door on the space of the person (personal): closing
// while its accesses end, shut once they have, told, the lock osixia-atoll-agent was
// told it for.
type spaceDoor struct {
	mu      sync.Mutex
	closing bool
	shut    bool
	told    uint64
	agent   uint64
}

// followSpace closes the door on the space of the person as soon as the
// computer is locked, the lid closed included, and tells osixia-atoll-agent once
// the accesses under way have ended, for each lock: osixia-atoll-agent waits for it
// a little before it sets the space aside. It opens it again at the
// unlock, what waited for it done then. Turning off, it stays closed.
func (a *App) followSpace() {
	if a.Agent == nil {
		return
	}
	l := a.Agent.StationLock()
	d := &a.spaceDoor
	d.mu.Lock()
	if l.Phase == station.PhaseNone {
		reopen := d.shut || personal.DoorClosed()
		d.shut, d.told, d.agent = false, 0, 0
		d.mu.Unlock()
		if reopen {
			personal.OpenDoor()
			log.Printf("lock: the space of the person open again")
			a.publishAll()
		}
		return
	}
	if !d.shut {
		start := !d.closing
		d.closing = true
		d.mu.Unlock()
		if start {
			go a.closeSpace()
		}
		return
	}
	// A restarted agent can restore the same lock with the same revision.
	tell := l.Phase != station.PhaseOff && (d.told != l.Revision || d.agent != l.Instance)
	if tell {
		d.told, d.agent = l.Revision, l.Instance
	}
	d.mu.Unlock()
	if tell {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
			defer cancel()
			if err := a.Agent.SpaceReleased(ctx, l.Revision); err != nil {
				log.Printf("lock: the space let go, not told: %v", err)
			}
		}()
	}
}

// closeSpace closes the door and waits for the accesses under way, then
// follows the lock again: told, or opened again if it ended meanwhile.
func (a *App) closeSpace() {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	err := personal.CloseDoor(ctx)
	d := &a.spaceDoor
	d.mu.Lock()
	d.closing = false
	// Opened again meanwhile, only closeSpace closing it: not shut.
	d.shut = err == nil && personal.DoorClosed()
	d.mu.Unlock()
	if err != nil {
		log.Printf("lock: the space of the person not let go: %v", err)
	} else {
		log.Printf("lock: the space of the person let go")
	}
	a.publishAll()
	a.followSpace()
}

var errLocked = errors.New("Cet ordinateur est verrouillé : tapez d’abord votre code de déverrouillage.")

// Unlock ends the lock by the code of unlocking, which osixia-atoll-agent checks
// and counts as at the opening.
func (p *API) Unlock(code string) error {
	if p.app.Agent == nil {
		return errors.New("Le verrouillage passe par l’agent de l’ordinateur.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	err := p.app.Agent.Unlock(ctx, code)
	p.app.publishAll()
	return err
}

// TurnOffLocked turns the computer off from the locked screen, without
// code (ARCHITECTURE.md 11.1.3): osixia-atoll-agent ends the lock as at the end of
// its delay, closes the islets and turns off; the screen of the shutdown
// shows it, from the state osixia-atoll-agent gives.
func (p *API) TurnOffLocked() error {
	if p.app.Agent == nil {
		return errors.New("Le verrouillage passe par l’agent de l’ordinateur.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	err := p.app.Agent.TurnOffLocked(ctx)
	p.app.publishAll()
	return err
}

// TurnOffUnanswered turns the computer off, the question of the power key
// left unanswered (ARCHITECTURE.md 11.1.2): osixia-atoll-agent does it all, an
// islet that does not close cut without asking, nobody being there.
func (p *API) TurnOffUnanswered() error {
	if p.app.Agent == nil {
		return errors.New("L’extinction passe par l’agent de l’ordinateur.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	err := p.app.Agent.TurnOffUnanswered(ctx)
	p.app.publishAll()
	return err
}

// RecoverLocked ends the lock by the recovery code, or the code of the
// administrator who keeps it, adminCode, and replaces the code of unlocking
// by secret, the islets kept (ARCHITECTURE.md 11.1.3); osixia-atoll-agent checks
// and counts them. The new recovery code, to note once, empty when the
// administrator recovers.
func (p *API) RecoverLocked(recovery, adminCode, secret string, useKey bool) (string, error) {
	if p.app.Agent == nil {
		return "", errors.New("Le verrouillage passe par l’agent de l’ordinateur.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	code, err := p.app.Agent.Recover(ctx, recovery, adminCode, secret, useKey)
	p.app.publishAll()
	// The codes changed even if the lock ended otherwise: the new recovery
	// code is shown all the same, the only time it can be.
	if code != "" {
		if err != nil {
			log.Printf("lock: recovered, %v", err)
		}
		return code, nil
	}
	return "", err
}

// SetLockDelay keeps the minutes the person chooses for the delay of the
// lock name, usual or for a public place, within their policy, which
// osixia-atoll-agent checks (ARCHITECTURE.md 11.1.3).
func (p *API) SetLockDelay(name string, public bool, minutes int) error {
	if p.app.Agent == nil {
		return errors.New("Le verrouillage passe par l’agent de l’ordinateur.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	err := p.app.Agent.SetLockDelay(ctx, name, public, minutes)
	p.app.publishAll()
	return err
}

var errLockDelay = errors.New("Ce délai n’est pas proposé.")

// SetPolicyLockDelay, in the administrator mode, gives the policy of the
// person these minutes for the delay of the lock name, usual or for a
// public place, proposed, or the longest if it was imposed.
func (p *API) SetPolicyLockDelay(name string, public bool, minutes int) error {
	d := policy.LockDelay(name)
	if !d.Known() || !d.Valid(minutes) {
		return errLockDelay
	}
	return p.app.editPolicy(func(c *policy.Policy) error {
		setting := c.LockDelaySetting(d, public)
		*setting = &policy.Setting[int]{Value: minutes, Imposed: policy.Imposed(*setting, c.Imposed)}
		return nil
	})
}

// SetPublicPlace takes the person to a public place, or out of one, which
// osixia-atoll-agent refuses when her policy puts her there (ARCHITECTURE.md
// 11.1.3, « Lieu public »).
func (p *API) SetPublicPlace(on bool) error {
	if p.app.Agent == nil {
		return errors.New("Le verrouillage passe par l’agent de l’ordinateur.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	err := p.app.Agent.SetPublicPlace(ctx, on)
	p.app.publishAll()
	return err
}

var errPublicPlace = errors.New("Ce choix n’est pas proposé.")

func (p *API) SetPublicMode(place string) error {
	if p.app.Agent == nil {
		return errNoAgent
	}
	return withTimeout(func(ctx context.Context) error {
		if err := p.app.Agent.SetPublicMode(ctx, place); err != nil {
			return err
		}
		p.app.publishAll()
		return nil
	})
}

// SetPolicyPublicPlace, in the administrator mode, sets when the policy of
// the person puts her in a public place: policy.PublicPlaces.
func (p *API) SetPolicyPublicPlace(place string) error {
	if !slices.Contains(policy.PublicPlaces, place) {
		return errPublicPlace
	}
	return p.app.editPolicy(func(c *policy.Policy) error {
		c.PublicPlace = &policy.Setting[string]{Value: place, Imposed: c.PublicModeLocked()}
		return nil
	})
}

// StayAwake starts or ends « Rester allumé » (ARCHITECTURE.md 11.1.3):
// osixia-atoll-agent holds its end and refuses it when the policy forbids it.
func (p *API) StayAwake(on bool) error {
	if p.app.Agent == nil {
		return errors.New("Le verrouillage passe par l’agent de l’ordinateur.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	err := p.app.Agent.StayAwake(ctx, on)
	p.app.publishAll()
	return err
}

// followIdle gives the display the lock by inactivity osixia-atoll-agent tells
// (ARCHITECTURE.md 11.1.3, « Inactivité »): in use only, its delay, and
// whether the computer stays awake. The screens darken before the lock and
// come back at a key or a click; osixia-atoll-agent locks, or refuses while the
// computer stays awake.
func (a *App) followIdle() {
	if a.Agent == nil || a.Display == nil {
		return
	}
	l := a.Agent.StationLock()
	minutes := l.IdleMinutes
	if l.Phase != station.PhaseNone {
		minutes = 0
	}
	awake := l.StayAwakeUntil > time.Now().UnixMilli()
	a.Display.SetIdleLock(minutes, awake, l.LidClosed, a.idleEvent)
}

// followLid moves what shows to the other screens while the lid is closed,
// and back once it opens, as for a screen unplugged (followScreens): on an
// external screen, the work goes on.
func (a *App) followLid() {
	if a.Agent == nil {
		return
	}
	if closed := a.Agent.StationLock().LidClosed; a.lidClosed.Swap(closed) != closed {
		go a.followScreens()
	}
}

// idleEvent takes what the display sees of the inactivity: the veils
// darken every screen before the lock, a key or a click takes them away.
func (a *App) idleEvent(event string) {
	switch event {
	case "dim":
		a.setIdleWarning(true)
	case "undim":
		a.setIdleWarning(false)
	case "lock":
		a.setIdleWarning(false)
		ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
		defer cancel()
		if err := a.Agent.LockIdle(ctx); err != nil {
			log.Printf("lock: not locked by inactivity: %v", err)
		}
	}
}

// setIdleWarning shows or takes away the veils of the warning before the
// lock by inactivity, the bars told only of a change.
func (a *App) setIdleWarning(on bool) {
	a.mu.Lock()
	changed := a.idleWarning != on
	a.idleWarning = on
	a.mu.Unlock()
	if changed {
		a.publishAll()
	}
}
