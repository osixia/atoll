package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/vault"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// An operation of Atoll that takes room does not begin when it would leave
// less than vault.MinFree on data, or in the vault it writes in
// (ARCHITECTURE.md 11.2.3). Each holds the room it needs, the most it takes
// at once, until it ends: two together never count the same room twice. In
// memory alone, nothing is held after a restart.

// roomNeed is what an operation writes at most in dir: data, or the open
// space of the person (own), whose vault is a file of data that grows as
// much.
type roomNeed struct {
	dir   string
	bytes uint64
	own   bool
}

// Works whose size is not known before, all small: an islet made, emptied or
// given its new version is a disk over its image; a backup, or the return to
// one, adds only its description, what changes later being the islet's.
const (
	roomIslet  = 64 << 20
	roomBackup = 128 << 20
)

// The times between two readings during an operation, by how far the limit
// is (roomRate).
const (
	roomHoldSoonest = 250 * time.Millisecond
	roomHoldLatest  = 5 * time.Second
)

// roomHoldMost bounds a size asked, far over any disk.
const roomHoldMost = 1 << 60

var (
	errRoomGone   = agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_NO_ROOM, "Il ne reste presque plus de place sur cet ordinateur. Libérez-en d’abord, puis réessayez.")
	errRoomUnread = errors.New("La place disponible ne peut pas être vérifiée.")
)

type roomHolds struct {
	// data is the directory of the data volume, space gives that of the open
	// space, "" without one; read gives the free bytes of one.
	data    string
	space   func() string
	read    func(dir string) (free, whole uint64, err error)
	changed func()
	// soonest and latest are roomHoldSoonest and roomHoldLatest, but in tests.
	soonest, latest time.Duration

	mu   sync.Mutex
	held map[string]uint64
	// waits are the needs of the updates refused, until one fits.
	waits [][]roomNeed
	// asked are the holds of the interface, by the name it gave.
	asked map[string]*askedHold
}

// computerRoom is that of this computer, as stateChanges; placed by main.
var computerRoom = newRoomHolds()

func newRoomHolds() *roomHolds {
	return &roomHolds{read: freeRoom, changed: func() {}, soonest: roomHoldSoonest, latest: roomHoldLatest, held: map[string]uint64{}, asked: map[string]*askedHold{}}
}

// place tells where data and the open space are, before anything is served.
func (h *roomHolds) place(data string, space func() string, changed func()) {
	h.data, h.space, h.changed = data, space, changed
}

// common is a writing of n bytes on data, out of any vault.
func (h *roomHolds) common(n uint64) []roomNeed {
	if h.data == "" {
		return nil
	}
	return []roomNeed{{dir: h.data, bytes: n}}
}

// own is a writing of n bytes in the open space.
func (h *roomHolds) own(n uint64) []roomNeed {
	if h.space == nil {
		return h.common(n)
	}
	dir := h.space()
	if dir == "" {
		return h.common(n)
	}
	return append(h.common(n), roomNeed{dir: dir, bytes: n, own: true})
}

// roomHold is the room one operation holds.
type roomHold struct {
	h      *roomHolds
	ctx    context.Context
	cancel context.CancelCauseFunc
	needs  []roomNeed
	held   []uint64
	over   bool
}

// take holds the needs of an operation, at most one for a directory, or says
// what is missing. The context it gives ends when the room goes meanwhile,
// taken by something else or by more than was told: the operation stops, and
// end says why.
func (h *roomHolds) take(ctx context.Context, needs ...roomNeed) (context.Context, *roomHold, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.fitsLocked(needs); err != nil {
		return ctx, nil, err
	}
	hold := &roomHold{h: h, needs: slices.Clone(needs)}
	for _, n := range needs {
		h.held[n.dir] += n.bytes
		hold.held = append(hold.held, n.bytes)
	}
	hold.ctx, hold.cancel = context.WithCancelCause(ctx)
	if len(needs) > 0 {
		go hold.watch()
	}
	return hold.ctx, hold, nil
}

func (h *roomHolds) fitsLocked(needs []roomNeed) error {
	var missing uint64
	var own bool
	for _, n := range needs {
		if n.bytes > roomHoldMost {
			return errRoomGone
		}
		free, _, err := h.read(n.dir)
		if err != nil {
			return errRoomUnread
		}
		if after := h.held[n.dir] + n.bytes + vault.MinFree; after > free && after-free > missing {
			missing, own = after-free, n.own
		}
	}
	if missing == 0 {
		return nil
	}
	where := "sur cet ordinateur"
	if own {
		where = "dans votre espace"
	}
	return agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_NO_ROOM,
		fmt.Sprintf("Il manque %s %s. Supprimez des sauvegardes ou d’anciennes versions, puis réessayez.", roomText(missing), where))
}

// roomText is missing bytes for the person, rounded up.
func roomText(n uint64) string {
	tenths := (n + 99_999_999) / 100_000_000
	if tenths%10 == 0 {
		return fmt.Sprintf("%d Go", tenths/10)
	}
	return fmt.Sprintf("%d,%d Go", tenths/10, tenths%10)
}

// left changes what is still to write, in the order of the needs; more than
// what is held is not checked again here, the readings are (watch).
func (r *roomHold) left(bytes ...uint64) {
	if r == nil {
		return
	}
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	if r.over {
		return
	}
	for i := range min(len(bytes), len(r.held)) {
		n := min(bytes[i], roomHoldMost)
		r.h.held[r.needs[i].dir] += n - r.held[i]
		r.held[i] = n
	}
}

// done tells how far a writing of total bytes is.
func (r *roomHold) done(n, total int64) {
	if r == nil || total <= 0 {
		return
	}
	part := 1 - min(max(float64(n)/float64(total), 0), 1)
	bytes := make([]uint64, len(r.needs))
	for i, need := range r.needs {
		bytes[i] = uint64(float64(need.bytes) * part)
	}
	r.left(bytes...)
}

// end gives the room back, once, and gives err, or that the room went when
// this is what stopped the operation.
func (r *roomHold) end(err error) error {
	if r == nil {
		return err
	}
	if err != nil && context.Cause(r.ctx) == errRoomGone {
		err = errRoomGone
	}
	h := r.h
	h.mu.Lock()
	if r.over {
		h.mu.Unlock()
		return err
	}
	r.over = true
	for i, n := range r.needs {
		if h.held[n.dir] -= r.held[i]; h.held[n.dir] == 0 {
			delete(h.held, n.dir)
		}
	}
	h.mu.Unlock()
	r.cancel(context.Canceled)
	h.recheck()
	return err
}

// watch reads the room again during the operation.
func (r *roomHold) watch() {
	for {
		least := uint64(roomHoldMost)
		for _, n := range r.needs {
			free, _, err := r.h.read(n.dir)
			if err != nil {
				continue
			}
			if free < vault.MinFree {
				r.cancel(errRoomGone)
				return
			}
			least = min(least, free-vault.MinFree)
		}
		wait := min(max(time.Duration(float64(least)/roomRate*float64(time.Second)), r.h.soonest), r.h.latest)
		select {
		case <-r.ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// roomError is what err says to the person of the room missing, nil for
// another failure.
func roomError(err error) error {
	var e *agentipc.Error
	if errors.As(err, &e) && e.Code == agentv1.ErrorCode_ERROR_CODE_NO_ROOM {
		return e
	}
	return nil
}

// withoutRoom is the answer to a request refused with err: for want of room, it
// says so; otherwise message.
func withoutRoom(err error, message string) *agentv1.Response {
	response := &agentv1.Response{Error: message}
	if room := roomError(err); room != nil {
		agentipc.SetError(response, room)
	}
	return response
}

// await keeps the needs of an update refused, told until one fits
// (StorageRoom.update_waits): the interface then tries again, once.
func (h *roomHolds) await(needs []roomNeed) {
	h.mu.Lock()
	first := len(h.waits) == 0
	if len(h.waits) < 64 && !slices.ContainsFunc(h.waits, func(w []roomNeed) bool { return slices.Equal(w, needs) }) {
		h.waits = append(h.waits, slices.Clone(needs))
	}
	h.mu.Unlock()
	if first {
		h.changed()
	}
}

func (h *roomHolds) waiting() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.waits) > 0
}

// recheck looks whether an update refused fits now, each time the room is
// read or given back: no reading of its own.
func (h *roomHolds) recheck() {
	h.mu.Lock()
	fits := slices.ContainsFunc(h.waits, func(w []roomNeed) bool { return h.fitsLocked(w) == nil })
	if fits {
		h.waits = nil
	}
	h.mu.Unlock()
	if fits {
		h.changed()
	}
}

// askedHold is one of the interface, which writes in the space itself.
type askedHold struct {
	*roomHold
	expiry *time.Timer
}

// The interface asks again well before roomAskedLasts; gone, its holds end.
// Moved by tests.
var roomAskedLasts = 2 * time.Minute

const roomAskedMost = 8

// ask answers ACTION_HOLD_ROOM: the room of r held, changed to what is left
// of it, or given back with nothing left.
func (h *roomHolds) ask(r *agentv1.RoomHold) error {
	if !frozenPrint.MatchString(r.GetId()) {
		return errors.New("Demande invalide.")
	}
	h.mu.Lock()
	a := h.asked[r.Id]
	if a == nil && r.OwnBytes == 0 && r.CommonBytes == 0 {
		h.mu.Unlock()
		return nil
	}
	if a != nil && (r.OwnBytes == 0 && r.CommonBytes == 0 || a.ctx.Err() != nil) {
		h.mu.Unlock()
		gone := a.ctx.Err() != nil
		h.drop(r.Id, a)
		if gone && r.OwnBytes|r.CommonBytes != 0 {
			return errRoomGone
		}
		return nil
	}
	full := a == nil && len(h.asked) >= roomAskedMost
	h.mu.Unlock()
	if full || r.OwnBytes > roomHoldMost || r.CommonBytes > roomHoldMost {
		return errors.New("Demande invalide.")
	}
	// What is written in the space is written on data too.
	needs := h.own(r.OwnBytes)
	for i := range needs {
		if !needs[i].own {
			needs[i].bytes += r.CommonBytes
		}
	}
	if a != nil {
		if len(needs) != len(a.needs) {
			h.drop(r.Id, a)
			return errVaultLocked
		}
		bytes := make([]uint64, len(needs))
		for i, n := range needs {
			// Less than before, never more: the rest was not checked.
			bytes[i] = min(n.bytes, a.needs[i].bytes)
		}
		a.left(bytes...)
		a.expiry.Reset(roomAskedLasts)
		return nil
	}
	_, hold, err := h.take(context.Background(), needs...)
	if err != nil {
		if r.Update && roomError(err) != nil {
			h.await(needs)
		}
		return err
	}
	a = &askedHold{roomHold: hold}
	h.mu.Lock()
	if h.asked[r.Id] != nil {
		h.mu.Unlock()
		return errors.Join(hold.end(nil), errors.New("Demande invalide."))
	}
	h.asked[r.Id] = a
	a.expiry = time.AfterFunc(roomAskedLasts, func() { h.drop(r.Id, a) })
	h.mu.Unlock()
	return nil
}

func (h *roomHolds) drop(id string, a *askedHold) {
	h.mu.Lock()
	if h.asked[id] == a {
		delete(h.asked, id)
	}
	if a.expiry != nil {
		a.expiry.Stop()
	}
	h.mu.Unlock()
	_ = a.end(nil)
}

// roomOf are the needs of the requests whose size is known here; the others
// hold theirs where they read it.
func (h *roomHolds) roomOf(action agentv1.Action) []roomNeed {
	switch action {
	case agentv1.Action_ACTION_ADD_ISLET, agentv1.Action_ACTION_MANAGED_ISLET_CREATE,
		agentv1.Action_ACTION_MANAGED_ISLET_RESET, agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION:
		return h.own(roomIslet)
	case agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE:
		return h.own(roomBackup)
	}
	return nil
}

// movesRoom are the requests after which the room is read again.
func movesRoom(action agentv1.Action) bool {
	switch action {
	case agentv1.Action_ACTION_REMOVE_ISLET, agentv1.Action_ACTION_MANAGED_ISLET_RESET,
		agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_DELETE, agentv1.Action_ACTION_DROP_PREVIOUS_ISLET,
		agentv1.Action_ACTION_REVERT_ISLET, agentv1.Action_ACTION_CLEAN_ISLET_IMAGES,
		agentv1.Action_ACTION_MANAGED_ISLET_DISCARD_FROZEN, agentv1.Action_ACTION_REMOVE_PERSON,
		agentv1.Action_ACTION_MANAGED_ISLET_FREEZE, agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION,
		agentv1.Action_ACTION_MANAGED_ISLET_RESTORE, agentv1.Action_ACTION_MANAGED_ISLET_EXPORT_STAGE,
		agentv1.Action_ACTION_IMPORT_POLICY, agentv1.Action_ACTION_EXPORT_POLICY:
		return true
	}
	return false
}

// withStorageRoom answers ACTION_HOLD_ROOM, holds the room of the requests of
// a known size, and has it read again after those that change it. begun tells
// a change of version already begun, never refused: it must end.
func withStorageRoom(call func(context.Context, *agentv1.Request) *agentv1.Response, r *storageRoom, begun func(id string) bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, request *agentv1.Request) *agentv1.Response {
		refuse := func(err error) *agentv1.Response {
			response := call(ctx, &agentv1.Request{ProtocolVersion: request.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil && response.Error == "" {
				agentipc.SetError(response, err)
			}
			return response
		}
		if request.Action == agentv1.Action_ACTION_HOLD_ROOM {
			return refuse(computerRoom.ask(request.RoomHold))
		}
		needs := computerRoom.roomOf(request.Action)
		if request.Action == agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION && begun(request.Environment) {
			needs = nil
		}
		if len(needs) > 0 {
			held, hold, err := computerRoom.take(ctx, needs...)
			if err != nil {
				return refuse(err)
			}
			ctx = held
			defer hold.end(nil)
		}
		response := call(ctx, request)
		if len(needs) > 0 && response.GetError() != "" && context.Cause(ctx) == errRoomGone {
			agentipc.SetError(response, errRoomGone)
		}
		if movesRoom(request.Action) {
			r.wake()
		}
		return response
	}
}
