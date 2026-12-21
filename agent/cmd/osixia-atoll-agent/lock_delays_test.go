package main

import (
	"errors"
	"io/fs"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// memFiles is a folder of osixia-atoll-agent in memory.
type memFiles map[string][]byte

func (m memFiles) Read(name string, _ int64) ([]byte, error) {
	if d, ok := m[name]; ok {
		return d, nil
	}
	return nil, fs.ErrNotExist
}

func (m memFiles) Write(name string, data []byte) error {
	m[name] = append([]byte{}, data...)
	return nil
}

// TestLockOff: the delay of the lock is the person's choice, kept in their
// folder, within the policy; imposed, never longer; read at each lock.
func TestLockOff(t *testing.T) {
	timers := &fakeTimers{}
	waited := time.Duration(0)
	l := newStationLock(func() {}, func() {}, nil)
	l.after = func(d time.Duration, fn func()) *time.Timer { waited = d; return timers.after(d, fn) }
	var given policy.Policy
	l.delays.given = func() policy.Policy { return given }
	files := memFiles{}
	l.reload(files)

	l.Lock()
	if waited != 3*time.Hour || l.State().OffMinutes != 180 {
		t.Fatalf("by default: %v, %v", waited, l.State())
	}
	l.set(agentv1.StationLock_PHASE_UNSPECIFIED)
	if err := l.SetDelay("lockOff", false, 30); err != nil {
		t.Fatal(err)
	}
	if err := l.SetDelay("lockOff", false, 45); err != errLockOffChoice {
		t.Fatalf("not offered: %v", err)
	}
	if err := l.SetDelay("sleep", false, 30); err != errLockOffChoice {
		t.Fatalf("unknown: %v", err)
	}
	l.reload(files)
	l.Lock()
	if waited != 30*time.Minute {
		t.Fatalf("chosen: %v", waited)
	}
	l.set(agentv1.StationLock_PHASE_UNSPECIFIED)
	given = policy.Policy{LockOff: &policy.Setting[int]{Value: 15, Imposed: true}}
	if s := l.State(); s.OffMinutes != 15 || s.Delays[2].Most != 15 || !s.Delays[2].Limited {
		t.Fatalf("imposed: %v", s)
	}
	if err := l.SetDelay("lockOff", false, 60); err != errLockOffMost {
		t.Fatalf("longer than imposed: %v", err)
	}
	// Its MDM locks it: said so.
	given.Locked = map[string]policy.Lock{"lockOff": policy.LockPerson}
	if err := l.SetDelay("lockOff", false, 60); !errors.Is(err, errLockOffMost) || err.Error() != "Ce délai est plus long que celui fixé par votre organisation." {
		t.Fatalf("longer than locked by the MDM: %v", err)
	}
	given = policy.Policy{LockOff: &policy.Setting[int]{Value: 60}}
	if s := l.State(); s.OffMinutes != 30 || s.Delays[2].Limited {
		t.Fatalf("proposed, chosen: %v", s)
	}
	// Not valid in the folder: none.
	files[lockDelaysFile] = []byte{0xff}
	l.reload(files)
	if s := l.State(); s.OffMinutes != 60 {
		t.Fatalf("not valid: %v", s)
	}
	// Immediate, 0, is a choice for the lid: it locks at once.
	if err := l.SetDelay("lidLock", false, 0); err != nil {
		t.Fatal(err)
	}
	l.Lid(true)
	if waited != 0 {
		t.Fatalf("lid at once: %v", waited)
	}
}

// TestIdleLockAndStayAwake: the delay of inactivity is the person's within
// their policy; « Rester allumé » refuses the lock by inactivity for its
// time, ends at the lock, the lid, its end or a policy that forbids it,
// and is refused when forbidden or locked (ARCHITECTURE.md 11.1.3).
func TestIdleLockAndStayAwake(t *testing.T) {
	timers := &fakeTimers{}
	l := newStationLock(func() {}, func() {}, nil)
	l.after = timers.after
	var given policy.Policy
	l.delays.given = func() policy.Policy { return given }
	files := memFiles{}
	l.reload(files)
	if s := l.State(); s.IdleMinutes != 10 || s.StayAwakeUntil != 0 || s.StayAwakeMinutes != 120 {
		t.Fatalf("by default: %v", s)
	}
	if err := l.SetDelay("idleLock", false, 7); err != errLockOffChoice {
		t.Fatalf("not offered: %v", err)
	}
	if err := l.SetDelay("idleLock", false, 30); err != nil || len(files[lockDelaysFile]) == 0 {
		t.Fatalf("chosen: %v %v", err, files)
	}
	given = policy.Policy{IdleLock: &policy.Setting[int]{Value: 5, Imposed: true}}
	if s := l.State(); s.IdleMinutes != 5 || s.Delays[1].Most != 5 {
		t.Fatalf("imposed: %v", s)
	}

	if err := l.StayAwake(true); err != nil || l.State().StayAwakeUntil == 0 {
		t.Fatalf("awake: %v", err)
	}
	if err := l.LockIdle(); err != errStayingAwake || l.Locked() {
		t.Fatalf("idle lock while awake: %v", err)
	}
	timers.waiting[len(timers.waiting)-1]()
	if l.State().StayAwakeUntil != 0 {
		t.Fatal("still awake past its time")
	}
	if err := l.LockIdle(); err != nil || !l.Locked() {
		t.Fatalf("idle lock: %v", err)
	}
	if err := l.StayAwake(true); err != errStationLocked {
		t.Fatalf("awake while locked: %v", err)
	}
	l.set(agentv1.StationLock_PHASE_UNSPECIFIED)

	// The lid ends it, as a lock; a policy that forbids it, at once.
	_ = l.StayAwake(true)
	l.Lid(true)
	if l.State().StayAwakeUntil != 0 {
		t.Fatal("awake past the lid")
	}
	l.Lid(false)
	_ = l.StayAwake(true)
	given.StayAwake = &policy.Setting[int]{Value: 0, Imposed: true}
	if s := l.State(); s.StayAwakeUntil != 0 || s.StayAwakeMinutes != 0 {
		t.Fatalf("forbidden: %v", s)
	}
	if err := l.StayAwake(true); err != errStayAwakeImposed {
		t.Fatalf("forbidden: %v", err)
	}
	given.Locked = map[string]policy.Lock{"stayAwake": policy.LockAll}
	if err := l.StayAwake(true); !errors.Is(err, errStayAwakeImposed) || err.Error() != "« Rester allumé » est interdit par votre organisation." {
		t.Fatalf("forbidden by the MDM: %v", err)
	}
	given.Locked = nil
	if err := l.LockIdle(); err != nil {
		t.Fatalf("idle lock once forbidden: %v", err)
	}
}

// TestPublicPlace: the delays of a public place apply when the person goes
// there or her policy puts her there, the shorter of the two; what shortens
// applies at once, what lengthens waits for the next lock; she cannot leave
// a place her policy imposes (ARCHITECTURE.md 11.1.3, « Lieu public »).
func TestPublicPlace(t *testing.T) {
	timers := &fakeTimers{}
	waited := time.Duration(0)
	clock := time.Unix(1_000_000, 0)
	l := newStationLock(func() {}, func() {}, nil)
	l.now = func() time.Time { return clock }
	l.after = func(d time.Duration, fn func()) *time.Timer { waited = d; return timers.after(d, fn) }
	var given policy.Policy
	l.delays.given = func() policy.Policy { return given }
	present := true
	l.present = func() bool { return present }
	files := memFiles{}
	l.reload(files)
	if s := l.State(); s.PublicPlace || s.IdleMinutes != 10 || s.OffMinutes != 180 {
		t.Fatalf("usual: %v", s)
	}

	// Locked in the usual place, then carried away: 15 minutes from now.
	l.Lock()
	clock = clock.Add(time.Hour)
	if err := l.SetPublic(true); err != nil {
		t.Fatal(err)
	}
	if s := l.State(); !s.PublicPlace || !s.PublicChosen || s.OffAt != clock.Add(15*time.Minute).UnixMilli() || waited != 15*time.Minute {
		t.Fatalf("public while locked: %v, %v", s, waited)
	}
	// Back: nothing lengthens before the next lock.
	if err := l.SetPublic(false); err != nil {
		t.Fatal(err)
	}
	if s := l.State(); s.PublicPlace || s.OffAt != clock.Add(15*time.Minute).UnixMilli() {
		t.Fatalf("back while locked: %v", s)
	}
	l.set(agentv1.StationLock_PHASE_UNSPECIFIED)

	// The shorter of the two: a usual delay already shorter stays.
	if err := l.SetDelay("idleLock", false, 2); err != nil {
		t.Fatal(err)
	}
	if err := l.SetDelay("idleLock", true, 5); err != nil {
		t.Fatal(err)
	}
	_ = l.SetPublic(true)
	if s := l.State(); s.IdleMinutes != 2 {
		t.Fatalf("shorter of the two: %v", s)
	}
	_ = l.SetPublic(false)

	// « Rester allumé » past its public time ends; forbidden there.
	if err := l.StayAwake(true); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(10 * time.Minute)
	_ = l.SetPublic(true)
	if s := l.State(); s.StayAwakeUntil != 0 || s.StayAwakeMinutes != 0 {
		t.Fatalf("awake in public: %v", s)
	}
	if err := l.StayAwake(true); err != errStayAwakePublic {
		t.Fatalf("awake in public: %v", err)
	}
	_ = l.SetPublic(false)

	// Away from the office, the policy puts her there: she cannot leave.
	given = policy.Policy{PublicPlace: &policy.Setting[string]{Value: policy.PublicOffsite, Imposed: true}}
	l.placeChanged()
	if s := l.State(); s.PublicPlace || s.PublicForced {
		t.Fatalf("at the office: %v", s)
	}
	present = false
	l.placeChanged()
	if s := l.State(); !s.PublicPlace || !s.PublicForced {
		t.Fatalf("away: %v", s)
	}
	if err := l.SetPublic(false); err != errPublicForced {
		t.Fatalf("left a place imposed: %v", err)
	}
	// The lid closed, then away: the lock at once.
	present = true
	l.placeChanged()
	l.Lid(true)
	if waited != 2*time.Minute {
		t.Fatalf("lid at the office: %v", waited)
	}
	present = false
	l.placeChanged()
	if s := l.State(); waited != 0 || s.LockedAt != clock.UnixMilli() {
		t.Fatalf("lid away: %v, %v", s, waited)
	}
	given = policy.Policy{PublicPlace: &policy.Setting[string]{Value: policy.PublicAlways, Imposed: true}}
	if s := l.State(); !s.PublicForced {
		t.Fatalf("always: %v", s)
	}
}

func TestPublicMode(t *testing.T) {
	l := newStationLock(func() {}, func() {}, nil)
	files := memFiles{}
	l.reload(files)
	mdm := &policy.MDMLayer[policy.Policy]{Document: policy.Policy{PublicPlace: &policy.Setting[string]{Value: policy.PublicAlways}}, Locks: map[string]policy.Lock{}}
	var local policy.Policy
	l.delays.given = func() policy.Policy { return policy.ResolvePolicy(local, mdm) }
	if s := l.State(); !s.PublicAutomatic || s.PublicForced {
		t.Fatal("MDM default", s)
	}
	if err := l.delays.SetPublicMode(policy.PublicNever); err != nil {
		t.Fatal(err)
	}
	if err := l.SetPublic(true); err != nil {
		t.Fatal(err)
	}
	l.reload(files)
	if s := l.State(); !s.PublicChosen || s.PublicAutomatic || !s.PublicPlace {
		t.Fatal("manual choice", s)
	}
	if err := l.SetPublic(false); err != nil {
		t.Fatal(err)
	}
	local.PublicPlace = &policy.Setting[string]{Value: policy.PublicOffsite}
	if l.State().PublicPlace {
		t.Fatal("local default overrode personal choice")
	}
	for _, lock := range []policy.Lock{policy.LockPerson, policy.LockAll} {
		mdm.Locks["publicPlace"] = lock
		if !l.State().PublicForced || l.delays.SetPublicMode(policy.PublicNever) == nil || l.SetPublic(false) == nil {
			t.Fatalf("ignored %s", lock)
		}
	}
	local.PublicPlace = &policy.Setting[string]{Value: policy.PublicNever, Imposed: true}
	if !l.State().PublicForced {
		t.Fatal("admin overrode lock for everyone")
	}
	mdm.Locks["publicPlace"] = policy.LockPerson
	if l.State().PublicPlace || l.delays.SetPublicMode(policy.PublicAlways) == nil {
		t.Fatal("admin lock ignored")
	}
	if err := l.SetPublic(true); err != nil || !l.State().PublicPlace {
		t.Fatal("manual protection refused", err)
	}
	delete(mdm.Locks, "publicPlace")
	local = policy.Policy{}
	if err := l.SetPublic(false); err != nil {
		t.Fatal(err)
	}
	l.reload(files)
	if l.State().PublicPlace || l.delays.SetPublicMode("invalid") == nil {
		t.Fatal("personal choice lost or invalid mode accepted")
	}
	l.reload(memFiles{})
	if !l.State().PublicAutomatic {
		t.Fatal("choice crossed accounts")
	}
}

func TestLockDelayMDMCeilings(t *testing.T) {
	delays := newLockDelays()
	delays.reload(memFiles{})
	mdm := &policy.MDMLayer[policy.Policy]{Locks: map[string]policy.Lock{}}
	delays.given = func() policy.Policy { return policy.ResolvePolicy(policy.Policy{}, mdm) }
	for _, d := range policy.LockDelays {
		for _, public := range []bool{false, true} {
			key := d.Key(public)
			choices := d.Choices()
			short, limit, long := choices[0], choices[1], choices[2]
			*mdm.Document.LockDelaySetting(d, public) = &policy.Setting[int]{Value: limit}
			if err := delays.Set(d, public, long); err != nil {
				t.Fatal(err)
			}
			for _, lock := range []policy.Lock{policy.LockPerson, policy.LockAll} {
				mdm.Locks[key] = lock
				if err := delays.Set(d, public, long); !errors.Is(err, errLockOffMost) {
					t.Fatalf("%s %s: %v", key, lock, err)
				}
				if err := delays.Set(d, public, short); err != nil {
					t.Fatal(err)
				}
				if got := delays.Value(d, public); !got.Limited || got.Minutes != short || got.Most != limit {
					t.Fatalf("%s %s: %+v", key, lock, got)
				}
			}
			delete(mdm.Locks, key)
			if got := delays.Value(d, public); got.Limited || got.Minutes != short {
				t.Fatalf("%s after unlock: %+v", key, got)
			}
		}
	}
}
