package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/vault"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The room left on the computer (ARCHITECTURE.md 11.2.3): that of data and
// that of the open space, each against its own size. The vault is a sparse
// file in data: data full, its file system loses writes it had accepted, and
// the disks of the islets with it. So the islets are paused before.

const (
	// Little room left, told under roomLow percent of the whole until
	// roomLowOver.
	roomLow     = 5
	roomLowOver = 6
	// Almost none, the islets paused under roomFull until roomFullOver: on a
	// small disk, before little room is told.
	roomFull     = vault.MinFree
	roomFullOver = 3 << 30
	// An islet opened under roomFull is paused again under roomLast, or
	// under half of what was left when it opened, if less: each opening
	// lets it delete files, without ever reaching the end. Under
	// roomNothing, none opens.
	roomLast    = 1 << 30
	roomNothing = 256 << 20
	// roomRate is the fastest writing the readings are spaced for, in
	// bytes per second.
	roomRate = 2 << 30
)

// The times between two readings, while an islet runs: as long as writing
// at roomRate leaves it far from the pause, within these bounds; without
// any, only what is shown is read again. Little room stops nothing: it is
// seen at the reading that comes. Moved by tests.
var (
	roomSoonest     = 500 * time.Millisecond
	roomSoonestFull = 250 * time.Millisecond
	roomLatest      = 30 * time.Second
	roomShown       = time.Minute
	roomRetry       = 5 * time.Second
)

// roomFailures are the readings that fail in a row before it is told.
const roomFailures = 3

var (
	errRoomOther   = errors.New("Il ne reste presque plus de place sur cet ordinateur : un seul îlot peut être ouvert à la fois. Fermez l’autre ou mettez-le en pause.")
	errRoomNothing = errors.New("Il ne reste plus de place sur cet ordinateur. Supprimez d’abord des sauvegardes ou d’anciennes versions, ou demandez à l’administrateur.")
)

// roomPermit lets an islet run while there is almost no room, down to
// limit; closing, it does not count as the one open.
type roomPermit struct {
	limit   uint64
	closing bool
}

type storageRoom struct {
	// data is the directory of the data volume, space gives that of the
	// open space, empty without one; read gives the free bytes of one and
	// its whole size.
	data    string
	space   func() string
	read    func(dir string) (free, whole uint64, err error)
	changed func()
	kick    chan struct{}

	mu sync.Mutex
	// computer is data, person the open space, mounted at personDir.
	computer, person roomVolume
	personDir        string
	// level is the worse of the two, shown what that one has left, own when
	// it is the space; free is the least left on either.
	level       agentv1.StorageRoom_Level
	free, shown uint64
	own         bool
	failures    int
	// running are the islets that run, as the events of libvirt tell.
	running map[string]bool
	// paused are those paused for want of room and not opened since.
	paused map[string]bool
	permit map[string]roomPermit
	// retry: a pause failed and is to be tried again soon.
	retry bool
}

// roomVolume is one of the two, as last read.
type roomVolume struct {
	free  uint64
	level agentv1.StorageRoom_Level
}

func newStorageRoom(data string, space func() string, changed func()) *storageRoom {
	return &storageRoom{data: data, space: space, read: freeRoom, changed: changed, kick: make(chan struct{}, 1),
		running: map[string]bool{}, paused: map[string]bool{}, permit: map[string]roomPermit{}}
}

func freeRoom(dir string) (free, whole uint64, err error) {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return 0, 0, err
	}
	return s.Bavail * uint64(s.Bsize), s.Blocks * uint64(s.Bsize), nil
}

// percent of whole, never past its range.
func percent(whole, n uint64) uint64 { return whole/100*n + whole%100*n/100 }

// roomLevel is the level of free bytes of whole after previous: the way back
// is further than the way in, so that nothing flickers.
func roomLevel(previous agentv1.StorageRoom_Level, free, whole uint64) agentv1.StorageRoom_Level {
	switch {
	case free < roomFull, previous == agentv1.StorageRoom_LEVEL_FULL && free < roomFullOver:
		return agentv1.StorageRoom_LEVEL_FULL
	case free < percent(whole, roomLow), previous != agentv1.StorageRoom_LEVEL_UNSPECIFIED && free < percent(whole, roomLowOver):
		return agentv1.StorageRoom_LEVEL_LOW
	}
	return agentv1.StorageRoom_LEVEL_UNSPECIFIED
}

// look reads the room now and gives its level. What cannot be read never
// lowers nor raises it: only what was read does.
func (r *storageRoom) look() agentv1.StorageRoom_Level {
	dir := r.space()
	free, whole, err := r.read(r.data)
	var ownFree, ownWhole uint64
	var ownErr error
	if dir != "" {
		ownFree, ownWhole, ownErr = r.read(dir)
	}
	r.mu.Lock()
	before := r.stateLocked()
	if dir != r.personDir {
		r.person, r.personDir = roomVolume{}, dir
	}
	if err == nil {
		r.computer = roomVolume{free, roomLevel(r.computer.level, free, whole)}
	}
	if dir != "" && ownErr == nil {
		r.person = roomVolume{ownFree, roomLevel(r.person.level, ownFree, ownWhole)}
	}
	failed := errors.Join(err, ownErr)
	if failed == nil {
		r.failures = 0
	} else if r.failures++; r.failures == roomFailures {
		log.Printf("storage: the room left cannot be read: %v", failed)
	}
	r.sawLocked(err == nil, dir != "" && ownErr == nil, failed == nil)
	if r.level != agentv1.StorageRoom_LEVEL_FULL {
		maps.DeleteFunc(r.permit, func(_ string, p roomPermit) bool { return !p.closing })
	}
	level := r.level
	told := !sameRoom(before, r.stateLocked())
	r.mu.Unlock()
	if told {
		r.changed()
	}
	computerRoom.recheck()
	return level
}

// sawLocked keeps the worse of what was just read, data, own or both (whole).
func (r *storageRoom) sawLocked(data, own, whole bool) {
	if !data && !own {
		return
	}
	worse, isOwn, least := r.computer, false, r.computer.free
	if own {
		if !data || r.person.level > worse.level || r.person.level == worse.level && r.person.free < worse.free {
			worse, isOwn = r.person, true
		}
		if !data || r.person.free < least {
			least = r.person.free
		}
	}
	// Read in part, it may be worse than that, never better.
	if !whole && worse.level < r.level {
		return
	}
	if worse.level != r.level {
		log.Printf("storage: %s, %d MiB left", worse.level, worse.free>>20)
	}
	r.level, r.shown, r.own, r.free = worse.level, worse.free, isOwn, least
}

func sameRoom(a, b *agentv1.StorageRoom) bool {
	return a.GetLevel() == b.GetLevel() && a.GetFreeBytes() == b.GetFreeBytes() && a.GetOwnSpace() == b.GetOwnSpace() &&
		a.GetUnreadable() == b.GetUnreadable() && a.GetUpdateWaits() == b.GetUpdateWaits() && slices.Equal(a.GetPausedIslets(), b.GetPausedIslets())
}

// State is the room for every response, nil when there is nothing to say.
func (r *storageRoom) State() *agentv1.StorageRoom {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stateLocked()
}

func (r *storageRoom) stateLocked() *agentv1.StorageRoom {
	s := &agentv1.StorageRoom{Level: r.level, Unreadable: r.failures >= roomFailures, PausedIslets: slices.Sorted(maps.Keys(r.paused)), UpdateWaits: computerRoom.waiting()}
	if s.Level == agentv1.StorageRoom_LEVEL_UNSPECIFIED && !s.Unreadable && !s.UpdateWaits && len(s.PausedIslets) == 0 {
		return nil
	}
	if s.Level != agentv1.StorageRoom_LEVEL_UNSPECIFIED {
		// Rounded, so that the interface is not told each writing.
		step := uint64(500_000_000)
		if r.shown < 2_000_000_000 {
			step = 100_000_000
		}
		s.FreeBytes, s.OwnSpace = r.shown/step*step, r.own
	}
	return s
}

// wake has the room read soon; nil, nothing.
func (r *storageRoom) wake() {
	if r == nil {
		return
	}
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// ran follows an islet that starts or stops running.
func (r *storageRoom) ran(id string, on bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	was := r.running[id]
	if on {
		r.running[id] = true
	} else {
		delete(r.running, id)
	}
	r.mu.Unlock()
	if was != on {
		r.wake()
	}
}

// off follows an islet that stopped: nothing is left of it here.
func (r *storageRoom) off(id string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	delete(r.permit, id)
	was := r.paused[id]
	delete(r.paused, id)
	r.mu.Unlock()
	r.ran(id, false)
	if was {
		r.changed()
	}
}

// opened follows an islet a request started or resumed.
func (r *storageRoom) opened(id string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	delete(r.paused, id)
	r.mu.Unlock()
	r.ran(id, true)
}

// hold marks an islet paused for want of room.
func (r *storageRoom) hold(id string) {
	r.mu.Lock()
	r.paused[id] = true
	delete(r.running, id)
	delete(r.permit, id)
	r.mu.Unlock()
	r.changed()
}

// closing lets an islet run to close cleanly.
func (r *storageRoom) closing(id string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.permit[id] = roomPermit{limit: r.limitLocked(), closing: true}
}

// limitLocked is down to where an islet opened now runs.
func (r *storageRoom) limitLocked() uint64 { return min(roomLast, r.free/2) }

// stops tells whether an islet that runs is to be paused now.
func (r *storageRoom) stops(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopsLocked(id)
}

func (r *storageRoom) stopsLocked(id string) bool {
	if r.level != agentv1.StorageRoom_LEVEL_FULL {
		return false
	}
	p, ok := r.permit[id]
	return !ok || r.free < p.limit
}

// next is when to read again, 0 for not before something happens.
func (r *storageRoom) next() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.running) == 0 {
		if r.level != agentv1.StorageRoom_LEVEL_UNSPECIFIED || r.failures > 0 {
			return roomShown
		}
		return 0
	}
	if r.failures > 0 {
		return roomRetry
	}
	if r.retry {
		return time.Second
	}
	soonest, floor := roomSoonest, uint64(roomFull)
	if r.level == agentv1.StorageRoom_LEVEL_FULL {
		soonest, floor = roomSoonestFull, 0
		for id := range r.running {
			floor = max(floor, r.permit[id].limit)
		}
	}
	if r.free <= floor {
		return soonest
	}
	return min(max(time.Duration(float64(r.free-floor)/roomRate*float64(time.Second)), soonest), roomLatest)
}

// follow reads the room for as long as ctx lasts: when woken, and at next
// while the computer is not locked, its islets then paused.
func (r *storageRoom) follow(ctx context.Context, m *managedIslets, station *stationLock) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.kick:
		case <-timer.C:
		}
		timer.Stop()
		if station.phaseNow() != agentv1.StationLock_PHASE_UNSPECIFIED {
			continue
		}
		r.step(ctx, m, station)
		if next := r.next(); next > 0 {
			timer.Reset(next)
		}
	}
}

// step reads the room once and pauses what is to be.
func (r *storageRoom) step(ctx context.Context, m *managedIslets, station *stationLock) {
	r.look()
	r.mu.Lock()
	stop := false
	for id := range r.running {
		stop = stop || r.stopsLocked(id)
	}
	again := r.retry
	r.mu.Unlock()
	if !stop {
		return
	}
	err := m.pauseForRoom(ctx, station)
	r.mu.Lock()
	r.retry = err != nil
	r.mu.Unlock()
	if err != nil && !again {
		log.Printf("storage: islets not paused, tried again: %v", err)
	}
}

// pauseForRoom pauses the islets that run without room for it, under the
// gate of the islets: a start under way ends first, then is paused too.
func (m *managedIslets) pauseForRoom(ctx context.Context, station *stationLock) error {
	var result error
	station.transition(func(phase agentv1.StationLock_Phase) {
		// Locked, the lock pauses them, or closes them to turn off.
		if phase != agentv1.StationLock_PHASE_UNSPECIFIED {
			return
		}
		for id, d := range m.snapshot() {
			if !m.room.stops(id) {
				continue
			}
			check, cancel := context.WithTimeout(ctx, agentipc.RequestTime)
			virsh, err := m.virsh(check, id, d.uuid)
			var state agentv1.PilotIsletState
			if err == nil {
				state, err = readPilotIsletState(check, virsh)
			}
			if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING {
				if err = pausePilotIslet(check, virsh); err == nil {
					log.Printf("managed islet %s: paused, almost no room left", id)
					m.room.hold(id)
				}
			} else if err == nil {
				m.room.ran(id, false)
			}
			cancel()
			if err != nil {
				result = errors.Join(result, fmt.Errorf("%s: %w", id, err))
			}
		}
	})
	return result
}

// admitRoom checks, before an islet starts or resumes for the person, that
// there is room for it: almost none left, one islet at a time. The caller
// holds stationLock.transitions.
func (m *managedIslets) admitRoom(ctx context.Context, id string) error {
	r := m.room
	if r == nil || r.look() != agentv1.StorageRoom_LEVEL_FULL {
		return nil
	}
	r.mu.Lock()
	free, permits := r.free, maps.Clone(r.permit)
	r.mu.Unlock()
	if free < roomNothing {
		return errRoomNothing
	}
	for other, d := range m.snapshot() {
		if other == id || permits[other].closing {
			continue
		}
		virsh, err := m.virsh(ctx, other, d.uuid)
		if err != nil {
			return err
		}
		state, err := readPilotIsletState(ctx, virsh)
		if err != nil {
			return err
		}
		if state == agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING {
			return errRoomOther
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	maps.DeleteFunc(r.permit, func(_ string, p roomPermit) bool { return !p.closing })
	r.permit[id] = roomPermit{limit: r.limitLocked()}
	return nil
}

// roomKeeps tells whether an islet the lock paused is not to be resumed at
// the unlock: the room went meanwhile. It is then as one paused for it.
func (m *managedIslets) roomKeeps(id string) bool {
	if m.room == nil || !m.room.stops(id) {
		return false
	}
	m.room.hold(id)
	return true
}

// followRoom follows, by the events of libvirt, the islets that run.
func (m *managedIslets) followRoom(id, event string) {
	if m.room == nil {
		return
	}
	word, detail, _ := strings.Cut(event, " ")
	switch word {
	case "Started", "Resumed":
		m.room.ran(id, true)
	case "Suspended":
		m.room.ran(id, false)
		// QEMU paused it itself on a writing that failed.
		if strings.Contains(strings.ToLower(detail), "i/o") && m.room.look() == agentv1.StorageRoom_LEVEL_FULL {
			m.room.hold(id)
		}
	case "Stopped", "Crashed":
		m.room.off(id)
	}
}

// readRoom reads which islets run, before their events are followed.
func (m *managedIslets) readRoom(ctx context.Context) {
	if m.room == nil {
		return
	}
	for id, d := range m.snapshot() {
		m.room.ran(id, isletRuns(ctx, id, d))
	}
	m.room.wake()
}
