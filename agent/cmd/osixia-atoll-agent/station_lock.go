package main

import (
	"context"
	"errors"
	"log"
	"os"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The lock of the computer (ARCHITECTURE.md 11.1.3): osixia-atoll-agent holds it,
// its timers and the code that ends it; the interface pauses the islets and
// shows the locked screen, and osixia-atoll-agent cuts their network and gives them
// no new device meanwhile (limit, 11.1.3). No sleep of the computer: the
// lid and the sleep keys lock instead.

type stationLock struct {
	mu sync.Mutex
	// transitions serializes what can run, pause or resume a guest, and the
	// pause and resume that follow the lock (managedIslets.pause, resume):
	// they call libvirt, which may be slow, so they never hold mu, which the
	// unlock and every response take. The lock changes its phase under mu
	// alone, then the islets are paused under transitions: a start that read
	// the phase unlocked under transitions ends before that pause, which
	// pauses it; one that begins after reads the phase locked and is refused.
	transitions sync.Mutex
	effects     sync.Mutex // serialize callbacks, including a concurrent unlock
	work        map[chan struct{}]struct{}
	lockFile    string
	phase       agentv1.StationLock_Phase
	lockAt      time.Time
	offAt       time.Time
	timer       *time.Timer
	revision    uint64
	now         func() time.Time
	after       func(time.Duration, func()) *time.Timer
	// changed tells what follows the lock: the network of the islets, the
	// state of every response.
	changed func()
	// adminLock closes the administrator mode (ARCHITECTURE.md 12.10).
	adminLock func()
	// inhibit keeps logind from sleeping while the lock is ours to do.
	inhibit   func(context.Context) (*os.File, error)
	inhibitor *os.File
	// delays are the delays of the person, usual and for a public place
	// (lock_delays.go): the lid closed before it locks, locked before it
	// turns off, read at each change of phase; without a key nor a click
	// before it locks, for the interface, which sees them.
	delays *lockDelays
	// present tells that a private network proves the presence of the
	// computer on the network of its organisation (ARCHITECTURE.md 9.2);
	// nil, never.
	present func() bool
	// wasPublic is the place the last state was given for (placeChanged).
	wasPublic bool
	// awakeSince and awakeUntil are the start and the end of « Rester
	// allumé », zero when not; awakeTimer ends it.
	awakeSince, awakeUntil time.Time
	awakeTimer             *time.Timer
	// aside tells whether the space of the person is set aside for the lock
	// of now (stationPreparation.Prepared), asideChanged that it became so;
	// nil before followAside.
	aside        func() bool
	asideChanged func()
	// changedAt is when the phase last changed; released, the revision the
	// interface let the space go for (ACTION_SPACE_RELEASED), releasedWake
	// closed when it tells it. interfaceWait bounds how long the
	// preparation waits for it from changedAt, 0 not at all.
	changedAt     time.Time
	released      uint64
	releasedWake  chan struct{}
	interfaceWait time.Duration
	// keyCleared tells whether the key of the vault is out of the memory
	// (vaults.keyCleared); nil, never.
	keyCleared func() bool
	// hasLid: the computer has a lid switch, set once at the start;
	// lidClosed: it is closed now (followLid, Lid).
	hasLid, lidClosed bool
}

// followAside publishes in the state whether the space is set aside,
// aside telling it, and calls changed when it becomes so.
func (l *stationLock) followAside(aside func() bool, changed func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.aside, l.asideChanged = aside, changed
}

// setAsideNow tells that the space of the person has just been set aside.
func (l *stationLock) setAsideNow() {
	l.mu.Lock()
	changed := l.asideChanged
	l.mu.Unlock()
	if changed != nil {
		changed()
	}
}

func newStationLock(changed, adminLock func(), inhibit func(context.Context) (*os.File, error)) *stationLock {
	return &stationLock{now: time.Now, after: time.AfterFunc, changed: changed, adminLock: adminLock, inhibit: inhibit, delays: newLockDelays()}
}

// SetActive takes the lid and the sleep from logind while Osixia Atoll is
// in use: always on our ISO, in an added session while its session is open,
// the other desktop of the Linux keeping its own.
func (l *stationLock) SetActive(ctx context.Context, active bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case active && l.inhibitor == nil && l.inhibit != nil:
		f, err := l.inhibit(ctx)
		if err != nil {
			log.Printf("lock: the sleep of the computer not held back: %v", err)
			return
		}
		l.inhibitor = f
	case !active && l.inhibitor != nil:
		l.inhibitor.Close()
		l.inhibitor = nil
	}
}

// Locked tells whether the computer is locked: the islets get no network
// nor new device.
func (l *stationLock) Locked() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.phase == agentv1.StationLock_PHASE_LOCKED || l.phase == agentv1.StationLock_PHASE_OFF
}

// phaseNow is the phase, read under mu.
func (l *stationLock) phaseNow() agentv1.StationLock_Phase {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.phase
}

// revisionNow is the revision of the lock, read under mu.
func (l *stationLock) revisionNow() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.revision
}

// transition runs a change of an islet that may call libvirt under
// transitions, with the phase read there (see transitions).
func (l *stationLock) transition(run func(agentv1.StationLock_Phase)) {
	l.transitions.Lock()
	defer l.transitions.Unlock()
	run(l.phaseNow())
}

// State is the lock for every response.
func (l *stationLock) State() *agentv1.StationLock {
	l.mu.Lock()
	place := l.place()
	public := place.active
	s := &agentv1.StationLock{Phase: l.phase, Revision: l.revision,
		OffMinutes: uint32(l.delays.Applied(policy.DelayOff, public)), IdleMinutes: uint32(l.delays.Applied(policy.DelayIdle, public)),
		StayAwakeMinutes: uint32(l.delays.Applied(policy.DelayAwake, public)),
		PublicPlace:      public, PublicChosen: place.manual, PublicForced: place.forced, PublicMode: place.mode, PublicAutomatic: place.automatic, HasLid: l.hasLid, LidClosed: l.lidClosed}
	for _, d := range policy.LockDelays {
		usual, away := l.delays.Value(d, false), l.delays.Value(d, true)
		s.Delays = append(s.Delays, &agentv1.LockDelay{Name: string(d), Minutes: uint32(usual.Minutes), Most: uint32(usual.Most), Limited: usual.Limited,
			PublicMinutes: uint32(away.Minutes), PublicMost: uint32(away.Most), PublicLimited: away.Limited})
	}
	if l.awake() {
		s.StayAwakeUntil = l.awakeUntil.UnixMilli()
	}
	if !l.lockAt.IsZero() {
		s.LockedAt = l.lockAt.UnixMilli()
	}
	if !l.offAt.IsZero() {
		s.OffAt = l.offAt.UnixMilli()
	}
	aside, keyCleared := l.aside, l.keyCleared
	l.mu.Unlock()
	if keyCleared != nil {
		s.VaultKeyCleared = keyCleared()
	}
	// Read without mu: Prepared reads the revision under it.
	if aside != nil && (s.Phase == agentv1.StationLock_PHASE_PAUSED || s.Phase == agentv1.StationLock_PHASE_LOCKED) {
		s.SpaceSetAside = aside()
	}
	return s
}

// set moves to phase, its timer armed, then tells what follows. The caller
// holds l.mu, released before changed.
func (l *stationLock) set(phase agentv1.StationLock_Phase) {
	l.setUntil(phase, time.Time{})
	l.saveLock()
}

// A restored lock already has an absolute deadline, even before the
// choices of the person are available.
func (l *stationLock) setUntil(phase agentv1.StationLock_Phase, deadline time.Time) {
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	// Locked or the lid closed, the computer no longer stays awake.
	if phase != agentv1.StationLock_PHASE_UNSPECIFIED {
		l.endAwake()
	}
	l.phase, l.lockAt, l.offAt = phase, time.Time{}, time.Time{}
	l.revision++
	l.changedAt = l.now()
	switch phase {
	case agentv1.StationLock_PHASE_PAUSED:
		l.armLid(l.delayNow(policy.DelayLid))
	case agentv1.StationLock_PHASE_LOCKED:
		if deadline.IsZero() {
			deadline = l.changedAt.Add(l.delayNow(policy.DelayOff))
		}
		l.armOff(l.changedAt, deadline)
	}
	log.Printf("lock: %s", phase)
}

type publicState struct {
	mode                              string
	active, manual, automatic, forced bool
}

// place combines the two ways to enter a public place. The caller holds mu.
func (l *stationLock) place() publicState {
	p := l.delays.policy()
	manual, choice := l.delays.PublicChoices()
	mode := p.PublicMode(choice)
	automatic := mode == policy.PublicAlways || mode == policy.PublicOffsite && (l.present == nil || !l.present())
	return publicState{mode: mode, manual: manual, automatic: automatic, active: manual || automatic, forced: automatic && p.PublicModeLocked()}
}

// delayNow is the delay d that applies in the place of now. The caller
// holds mu.
func (l *stationLock) delayNow(d policy.LockDelay) time.Duration {
	public := l.place().active
	return time.Duration(l.delays.Applied(d, public)) * time.Minute
}

// armLid locks after the lid stayed closed for after. The caller holds mu,
// in PHASE_PAUSED.
func (l *stationLock) armLid(after time.Duration) {
	if l.timer != nil {
		l.timer.Stop()
	}
	revision := l.revision
	l.lockAt = l.now().Add(after)
	l.timer = l.after(after, func() { l.lock(&revision) })
}

// armOff turns off at deadline. The caller holds mu, in PHASE_LOCKED.
func (l *stationLock) armOff(now, deadline time.Time) {
	if l.timer != nil {
		l.timer.Stop()
	}
	revision := l.revision
	l.offAt = deadline
	l.timer = l.after(deadline.Sub(now), func() { l.turnOff(revision) })
}

// placeChanged follows a change of the place or of the delays (the policy,
// a presence proved or lost, the person going to a public place): what
// shortens applies at once, counted from now; what lengthens waits for the
// next lock (ARCHITECTURE.md 11.1.3, « Lieu public »).
func (l *stationLock) placeChanged() {
	l.mu.Lock()
	public := l.place().active
	changed := public != l.wasPublic
	l.wasPublic = public
	now := l.now()
	switch l.phase {
	case agentv1.StationLock_PHASE_PAUSED:
		if after := l.delayNow(policy.DelayLid); now.Add(after).Before(l.lockAt) {
			l.armLid(after)
			changed = true
		}
	case agentv1.StationLock_PHASE_LOCKED:
		if end := now.Add(l.delayNow(policy.DelayOff)); end.Before(l.offAt) && (public || l.delays.offKnown()) {
			l.armOff(now, end)
			l.saveLock()
			changed = true
		}
	}
	if !l.awakeUntil.IsZero() {
		if end := l.awakeSince.Add(l.delayNow(policy.DelayAwake)); !end.After(now) {
			l.endAwake()
			changed = true
		} else if end.Before(l.awakeUntil) {
			l.armAwake(end)
			changed = true
		}
	}
	l.mu.Unlock()
	if changed {
		log.Printf("lock: place or delays changed, public %t", public)
		l.tell()
	}
}

func (l *stationLock) tell() {
	l.effects.Lock()
	defer l.effects.Unlock()
	if l.changed != nil {
		l.changed()
	}
}

// Lock locks now.
func (l *stationLock) Lock() { l.lock(nil) }

// A lid timer can only lock the pause that started it.
func (l *stationLock) lock(lidRevision *uint64) {
	l.mu.Lock()
	if lidRevision != nil && *lidRevision != l.revision || l.phase == agentv1.StationLock_PHASE_LOCKED || l.phase == agentv1.StationLock_PHASE_OFF {
		l.mu.Unlock()
		return
	}
	l.set(agentv1.StationLock_PHASE_LOCKED)
	l.mu.Unlock()
	if l.adminLock != nil {
		l.adminLock()
	}
	l.tell()
}

var (
	errStayingAwake = errors.New("Cet ordinateur reste allumé : il ne se verrouille pas par inactivité.")
	// « Rester allumé » refused, each saying why: forbidden by the policy,
	// by the public place without policy or by the choice of the person
	// there, or by the choice of the person for her usual place.
	errStayAwakeImposed = errors.New("« Rester allumé » est interdit par l’administrateur.")
	errStayAwakePublic  = errors.New("« Rester allumé » n’est pas permis en lieu public.")
	errStayAwakeChosen  = errors.New("« Rester allumé » est coupé dans Énergie.")
)

// awakeRefusal says why « Rester allumé » is forbidden in the place of now,
// as the interface says it. The caller holds mu.
func (l *stationLock) awakeRefusal() error {
	public := l.place().active
	imposed := func(public bool) error {
		return lockedRefusal(errStayAwakeImposed, policy.SetBy(l.delays.policy().Locked, policy.DelayAwake.Key(public)), "« Rester allumé » est interdit")
	}
	usual := l.delays.Value(policy.DelayAwake, false)
	if usual.Limited && usual.Most == 0 {
		return imposed(false)
	}
	if public {
		v := l.delays.Value(policy.DelayAwake, true)
		if v.Limited && v.Most == 0 {
			return imposed(true)
		}
		if v.Minutes == 0 {
			return errStayAwakePublic
		}
	}
	return errStayAwakeChosen
}

// LockIdle locks for the inactivity the interface sees, unless the
// computer stays awake (ARCHITECTURE.md 11.1.3, « Inactivité »).
func (l *stationLock) LockIdle() error {
	l.mu.Lock()
	awake := l.awake()
	l.mu.Unlock()
	if awake {
		return errStayingAwake
	}
	l.lock(nil)
	return nil
}

// awake tells whether the computer stays awake now: within its time, and
// within the longest the policy and the place let it last now, a policy
// that forbids it ending it at once. The caller holds mu.
func (l *stationLock) awake() bool {
	now := l.now()
	return !l.awakeUntil.IsZero() && now.Before(l.awakeUntil) && now.Before(l.awakeSince.Add(l.delayNow(policy.DelayAwake)))
}

// endAwake ends « Rester allumé ». The caller holds mu.
func (l *stationLock) endAwake() {
	if l.awakeTimer != nil {
		l.awakeTimer.Stop()
		l.awakeTimer = nil
	}
	l.awakeSince, l.awakeUntil = time.Time{}, time.Time{}
}

// armAwake ends « Rester allumé » at end. The caller holds mu.
func (l *stationLock) armAwake(end time.Time) {
	if l.awakeTimer != nil {
		l.awakeTimer.Stop()
	}
	l.awakeUntil = end
	var timer *time.Timer
	timer = l.after(end.Sub(l.now()), func() {
		l.mu.Lock()
		if l.awakeTimer != timer {
			l.mu.Unlock()
			return
		}
		l.endAwake()
		l.mu.Unlock()
		log.Printf("lock: no longer staying awake")
		l.tell()
	})
	l.awakeTimer = timer
}

// StayAwake keeps the screens on and the computer unlocked by inactivity
// for the longest the policy and the place let it last, or ends it: in use
// only, 0 forbidding it. osixia-atoll-agent holds its end; the interface follows
// it.
func (l *stationLock) StayAwake(on bool) error {
	l.mu.Lock()
	switch {
	case !on:
		if l.awakeUntil.IsZero() {
			l.mu.Unlock()
			return nil
		}
		l.endAwake()
	case l.phase != agentv1.StationLock_PHASE_UNSPECIFIED:
		l.mu.Unlock()
		return errStationLocked
	case l.delayNow(policy.DelayAwake) <= 0:
		err := l.awakeRefusal()
		l.mu.Unlock()
		return err
	default:
		l.endAwake()
		l.awakeSince = l.now()
		l.armAwake(l.awakeSince.Add(l.delayNow(policy.DelayAwake)))
	}
	l.mu.Unlock()
	log.Printf("lock: staying awake %t", on)
	l.tell()
	return nil
}

// reload takes the choices of the space now open, and ends « Rester
// allumé », which was the person's before.
func (l *stationLock) reload(files personaldir.Files) {
	l.delays.reload(files)
	l.mu.Lock()
	awake := !l.awakeUntil.IsZero()
	l.endAwake()
	l.mu.Unlock()
	if awake {
		l.tell()
	}
	l.placeChanged()
}

var errPublicForced = errors.New("Le lieu public est fixé par l’administrateur.")

// SetPublic takes the person to a public place, or out of one, unless her
// policy puts her there; what shortens applies at once.
func (l *stationLock) SetPublic(on bool) error {
	l.mu.Lock()
	forced := l.place().forced
	l.mu.Unlock()
	if !on && forced {
		return lockedRefusal(errPublicForced, policy.SetBy(l.delays.policy().Locked, "publicPlace"), "Le lieu public est fixé")
	}
	if err := l.delays.SetPublic(on); err != nil {
		return err
	}
	l.placeChanged()
	return nil
}

// SetDelay keeps the choice of the person for a delay of the lock; what
// shortens applies at once.
func (l *stationLock) SetDelay(name string, public bool, minutes int) error {
	d := policy.LockDelay(name)
	if !d.Known() {
		return errLockOffChoice
	}
	if err := l.delays.Set(d, public, minutes); err != nil {
		return err
	}
	l.placeChanged()
	return nil
}

// knowLid takes the lid as osixia-atoll-agent finds it at its start. Closed
// already, it changes nothing to the lock: the computer may start in a dock.
// closed is read under mu, so that an event come meanwhile wins (Lid).
func (l *stationLock) knowLid(found bool, closed func() bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hasLid, l.lidClosed = found, found && closed()
}

// LidAside tells whether the lid is closed and nobody works: paused, locked
// or turning off. Unlocked on an external screen, the computer is in use,
// its lid closed or not.
func (l *stationLock) LidAside() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lidClosed && l.phase != agentv1.StationLock_PHASE_UNSPECIFIED
}

// Lid follows the lid: closed, the islets pause at once and the computer
// locks a little later; opened before, everything goes on.
func (l *stationLock) Lid(closed bool) {
	l.mu.Lock()
	l.lidClosed = closed
	switch {
	case closed && l.phase == agentv1.StationLock_PHASE_UNSPECIFIED:
		l.set(agentv1.StationLock_PHASE_PAUSED)
	case !closed && l.phase == agentv1.StationLock_PHASE_PAUSED:
		l.set(agentv1.StationLock_PHASE_UNSPECIFIED)
	default:
		l.mu.Unlock()
		return
	}
	l.mu.Unlock()
	l.tell()
}

// turnOff ends a long lock: the interface closes the islets and turns the
// computer off.
func (l *stationLock) turnOff(revision uint64) {
	l.mu.Lock()
	if revision != l.revision || l.phase != agentv1.StationLock_PHASE_LOCKED {
		l.mu.Unlock()
		return
	}
	l.set(agentv1.StationLock_PHASE_OFF)
	l.mu.Unlock()
	l.tell()
}

// TurnOffNow ends the lock at once as at the end of its delay, asked from
// the locked screen without code (ARCHITECTURE.md 11.1.3, « Éteindre depuis
// l’écran verrouillé »): osixia-atoll-agent closes the islets, cut at the end of
// their time, then turns off (unattendedOff), nothing of them shown again.
// Only locked: the lid closed alone, the screen offers nothing.
func (l *stationLock) TurnOffNow() error {
	l.mu.Lock()
	switch l.phase {
	case agentv1.StationLock_PHASE_OFF:
		l.mu.Unlock()
		return nil
	case agentv1.StationLock_PHASE_LOCKED:
	default:
		l.mu.Unlock()
		return errNotLocked
	}
	log.Printf("lock: turned off from the locked screen")
	l.set(agentv1.StationLock_PHASE_OFF)
	l.mu.Unlock()
	l.tell()
	return nil
}

// TurnOffUnanswered turns the computer off as at the end of a lock, the
// question of the power key left unanswered (ARCHITECTURE.md 11.1.2,
// « Bouton d’alimentation »): nobody is there, the administrator mode
// closes and osixia-atoll-agent does the rest (unattendedOff), once however
// often it is asked. Refused locked, or the lid closed: the question does
// not show then.
func (l *stationLock) TurnOffUnanswered() error {
	l.mu.Lock()
	switch l.phase {
	case agentv1.StationLock_PHASE_OFF:
		l.mu.Unlock()
		return nil
	case agentv1.StationLock_PHASE_UNSPECIFIED:
	default:
		l.mu.Unlock()
		return errStationLocked
	}
	log.Printf("lock: turned off, the power key unanswered")
	l.set(agentv1.StationLock_PHASE_OFF)
	l.mu.Unlock()
	if l.adminLock != nil {
		l.adminLock()
	}
	l.tell()
	return nil
}

var (
	errNotLocked     = errors.New("Cet ordinateur n’est pas verrouillé.")
	errTurningOff    = errors.New("L’ordinateur s’éteint : vous retrouverez tout au rallumage.")
	errStationLocked = errors.New("Cet ordinateur est verrouillé. Déverrouillez-le avant de continuer.")
)

// Unlock ends the lock by the code of unlocking of the person, checked by
// the vault and counted as at the opening.
// Turning off, it is too late: the islets are closing.
func (l *stationLock) Unlock(ctx context.Context, v *vaults, code string) error {
	l.mu.Lock()
	phase, revision := l.phase, l.revision
	l.mu.Unlock()
	switch phase {
	case agentv1.StationLock_PHASE_UNSPECIFIED:
		return errNotLocked
	case agentv1.StationLock_PHASE_OFF:
		return errTurningOff
	}
	if err := v.CheckUnlock(ctx, code); err != nil {
		return err
	}
	return l.end(revision)
}

// Recover ends the lock by the recovery code of the person, or the code of
// the administrator who keeps it (r.AdminCurrentCode), counted as at the
// start: the vault stays open, its code of unlocking replaced by the one
// chosen, r.VaultSecret, and its recovery code by a new one, given once
// (ARCHITECTURE.md 11.1.3). The lock ended meanwhile, the codes are changed
// all the same and the new recovery code still given.
func (l *stationLock) Recover(ctx context.Context, v *vaults, r *agentv1.Request) (string, error) {
	l.mu.Lock()
	phase, revision := l.phase, l.revision
	l.mu.Unlock()
	switch phase {
	case agentv1.StationLock_PHASE_UNSPECIFIED:
		return "", errNotLocked
	case agentv1.StationLock_PHASE_OFF:
		return "", errTurningOff
	}
	var code string
	var err error
	if r.AdminCurrentCode != "" {
		err = v.recoverByAdministrator(ctx, r.AdminCurrentCode, r.VaultSecret, r.VaultUseKey, true)
	} else {
		code, err = v.recover(ctx, r.VaultRecovery, r.VaultSecret, r.VaultUseKey, true)
	}
	if err != nil {
		return "", err
	}
	return code, l.end(revision)
}

// end ends the lock taken at revision, once its code is checked.
func (l *stationLock) end(revision uint64) error {
	l.mu.Lock()
	if l.revision != revision {
		turningOff := l.phase == agentv1.StationLock_PHASE_OFF
		l.mu.Unlock()
		if turningOff {
			return errTurningOff
		}
		return errors.New("L’écran a changé. Réessayez.")
	}
	l.set(agentv1.StationLock_PHASE_UNSPECIFIED)
	l.mu.Unlock()
	l.tell()
	return nil
}

// interfaceRelease is how long the preparation of a lock waits for the
// interface to let the space of the person go, from the change of phase:
// past it, it goes on without, the security never depending on the
// interface, nor on its presence (an added session without it).
const interfaceRelease = 20 * time.Second

var errInterfaceLate = errors.New("the interface did not let the space go in time")

// spaceReleased takes that the interface let the space of the person go
// for the lock at revision: nothing more of it read or written until the
// unlock. Untrusted, it only shortens the wait of the preparation.
func (l *stationLock) spaceReleased(revision uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if revision != l.revision || (l.phase != agentv1.StationLock_PHASE_PAUSED && l.phase != agentv1.StationLock_PHASE_LOCKED) {
		return errStationWorkChanged
	}
	l.released = revision
	if l.releasedWake != nil {
		close(l.releasedWake)
		l.releasedWake = nil
	}
	return nil
}

// waitReleased waits for the interface to let the space go for the lock at
// revision, interfaceWait at most from the change of phase
// (errInterfaceLate past it); at once without interfaceWait.
func (l *stationLock) waitReleased(ctx context.Context, revision uint64) error {
	for {
		l.mu.Lock()
		if l.revision != revision {
			l.mu.Unlock()
			return errStationWorkChanged
		}
		if l.released == revision || l.interfaceWait <= 0 {
			l.mu.Unlock()
			return nil
		}
		left := l.changedAt.Add(l.interfaceWait).Sub(l.now())
		if l.releasedWake == nil {
			l.releasedWake = make(chan struct{})
		}
		wake := l.releasedWake
		l.mu.Unlock()
		if left <= 0 {
			return errInterfaceLate
		}
		timer := time.NewTimer(left)
		select {
		case <-wake:
			timer.Stop()
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}

// withStationLock adds the lock to the local API: its actions, its state in
// every response.
func withStationLock(call func(context.Context, *agentv1.Request) *agentv1.Response, l *stationLock, v *vaults) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var err error
		var recovery string
		action := r.Action
		// Locked, the vault open is recovered here; at the start, closed,
		// by the vault alone.
		if action == agentv1.Action_ACTION_RECOVER_VAULT && l.State().Phase == agentv1.StationLock_PHASE_UNSPECIFIED {
			action = agentv1.Action_ACTION_UNSPECIFIED
		}
		switch action {
		case agentv1.Action_ACTION_LOCK:
			if r.LockIdle {
				err = l.LockIdle()
			} else {
				l.Lock()
			}
		case agentv1.Action_ACTION_SET_PUBLIC_MODE:
			err = l.delays.SetPublicMode(r.Id)
			if err == nil {
				l.placeChanged()
			}
		case agentv1.Action_ACTION_SET_PUBLIC_PLACE:
			err = l.SetPublic(r.PublicPlace)
		case agentv1.Action_ACTION_STAY_AWAKE:
			err = l.StayAwake(r.StayAwake)
		case agentv1.Action_ACTION_TURN_OFF_LOCKED:
			err = l.TurnOffNow()
		case agentv1.Action_ACTION_TURN_OFF_UNANSWERED:
			err = l.TurnOffUnanswered()
		case agentv1.Action_ACTION_UNLOCK:
			err = l.Unlock(ctx, v, r.VaultSecret)
			r.VaultSecret = ""
		case agentv1.Action_ACTION_SET_LOCK_DELAY:
			err = l.SetDelay(r.LockDelay, r.LockDelayPublic, int(r.LockDelayMinutes))
		case agentv1.Action_ACTION_SPACE_RELEASED:
			err = l.spaceReleased(r.SpaceReleasedLock)
		case agentv1.Action_ACTION_RECOVER_VAULT:
			recovery, err = l.Recover(ctx, v, r)
			r.VaultSecret, r.VaultRecovery, r.AdminCurrentCode = "", "", ""
		default:
			if stationWorkAction(r.Action) {
				var end func()
				end, err = l.beginWork()
				if err != nil {
					break
				}
				defer end()
			}
			response := call(ctx, r)
			response.StationLock = l.State()
			return response
		}
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		response.VaultRecoveryCode = recovery
		if err != nil {
			response.Error = err.Error()
		}
		response.StationLock = l.State()
		return response
	}
}
