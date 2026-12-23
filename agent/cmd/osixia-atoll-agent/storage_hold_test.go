package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The other tests never depend on the room left where they run.
func init() {
	computerRoom.read = func(string) (uint64, uint64, error) { return 1 << 40, 1 << 41, nil }
}

// testRoom is a computer whose room a test sets, in place of the real one.
type testRoom struct {
	*roomHolds
	mu    sync.Mutex
	free  map[string]uint64
	err   error
	bumps int
}

func newTestRoom(t *testing.T, data, space uint64) *testRoom {
	f := &testRoom{roomHolds: newRoomHolds(), free: map[string]uint64{"data": data, "space": space}}
	f.read = func(dir string) (uint64, uint64, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.free[dir], 1 << 41, f.err
	}
	f.place("data", func() string { return "space" }, func() { f.mu.Lock(); f.bumps++; f.mu.Unlock() })
	f.soonest, f.latest = time.Millisecond, 5*time.Millisecond
	former := computerRoom
	computerRoom = f.roomHolds
	t.Cleanup(func() {
		if held := f.heldNow(); len(held) != 0 {
			t.Errorf("still held at the end: %v", held)
		}
		computerRoom = former
	})
	return f
}

func (h *roomHolds) heldNow() map[string]uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	held := map[string]uint64{}
	for dir, n := range h.held {
		held[dir] = n
	}
	return held
}

func (f *testRoom) set(dir string, free uint64) {
	f.mu.Lock()
	f.free[dir] = free
	f.mu.Unlock()
}

func (f *testRoom) fail(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

func (f *testRoom) told() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bumps
}

// Just enough is taken, one byte less is not, on data as in the space, and
// the refusal says what is missing, rounded up.
func TestRoomHoldLimit(t *testing.T) {
	f := newTestRoom(t, 12*gib, 100*gib)
	try := func(needs []roomNeed) string {
		_, hold, err := f.take(t.Context(), needs...)
		if err == nil {
			_ = hold.end(nil)
			return ""
		}
		if agentipc.ErrorCodeOf(err) != agentv1.ErrorCode_ERROR_CODE_NO_ROOM {
			t.Fatalf("not told as want of room: %v", err)
		}
		return err.Error()
	}
	if err := try(f.common(10 * gib)); err != "" {
		t.Fatalf("at the limit: %s", err)
	}
	if err := try(f.common(10*gib + 1)); !strings.Contains(err, "Il manque 0,1 Go sur cet ordinateur.") {
		t.Fatalf("over the limit: %q", err)
	}
	// What goes in the space goes on data too.
	if err := try(f.own(10 * gib)); err != "" {
		t.Fatalf("the space, at the limit of data: %s", err)
	}
	if err := try(f.own(10*gib + 1)); !strings.Contains(err, "sur cet ordinateur") {
		t.Fatalf("the space, over the limit of data: %q", err)
	}
	f.set("data", 100*gib)
	f.set("space", 12*gib)
	if err := try(f.own(10 * gib)); err != "" {
		t.Fatalf("at the limit of the space: %s", err)
	}
	if err := try(f.own(10*gib + 1_000_000_000)); !strings.Contains(err, "Il manque 1 Go dans votre espace.") {
		t.Fatalf("over the limit of the space: %q", err)
	}
	if err := try(f.common(50 * gib)); err != "" {
		t.Fatalf("the space small, on data: %s", err)
	}
	if err := try(f.common(1<<64 - 1)); err == "" {
		t.Fatal("a size out of any bound taken")
	}
	f.fail(errors.New("gone"))
	if _, _, err := f.take(t.Context(), f.common(1)...); err != errRoomUnread {
		t.Fatalf("a room not read: %v", err)
	}
	f.fail(nil)
}

// Two operations never count the same room twice; what one gives back, or
// has written, is the other's.
func TestRoomHoldTogether(t *testing.T) {
	f := newTestRoom(t, 22*gib, 100*gib)
	_, a, err := f.take(t.Context(), f.common(12*gib)...)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.take(t.Context(), f.own(12*gib)...); roomError(err) == nil {
		t.Fatalf("the same room twice: %v", err)
	}
	_, b, err := f.take(t.Context(), f.own(8*gib)...)
	if err != nil {
		t.Fatalf("beside the first: %v", err)
	}
	_ = b.end(nil)
	// Half written, half held.
	f.set("data", 16*gib)
	a.done(6, 12)
	if held := f.heldNow(); held["data"] != 6*gib {
		t.Fatalf("%v", held)
	}
	_, b, err = f.take(t.Context(), f.common(8*gib)...)
	if err != nil {
		t.Fatal(err)
	}
	if a.end(errors.New("failed")).Error() != "failed" || a.end(nil) != nil || f.heldNow()["data"] != 8*gib {
		t.Fatal("not given back once")
	}
	a.left(gib)
	_ = b.end(context.Canceled)
}

// A size false or unknown: the room gone meanwhile stops the operation,
// which says why; a cancellation stays one.
func TestRoomHoldGoes(t *testing.T) {
	f := newTestRoom(t, 10*gib, 10*gib)
	ctx, hold, err := f.take(t.Context(), f.own(gib)...)
	if err != nil {
		t.Fatal(err)
	}
	f.set("space", 2*gib-1)
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("not stopped")
	}
	if err := hold.end(ctx.Err()); err != errRoomGone {
		t.Fatal(err)
	}
	f.set("space", 10*gib)
	parent, cancel := context.WithCancel(t.Context())
	ctx, hold, err = f.take(parent, f.own(gib)...)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := hold.end(ctx.Err()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// The holds of the interface: asked again with what is left, given back, or
// gone with it.
func TestRoomAsked(t *testing.T) {
	f := newTestRoom(t, 30*gib, 30*gib)
	id := strings.Repeat("a", 64)
	ask := func(id string, own, common uint64) error {
		return f.ask(&agentv1.RoomHold{Id: id, OwnBytes: own, CommonBytes: common})
	}
	if ask("x", 1, 1) == nil || ask(id, 0, 0) != nil {
		t.Fatal("a name refused, or nothing given back")
	}
	if err := ask(id, 10*gib, 5*gib); err != nil {
		t.Fatal(err)
	}
	if held := f.heldNow(); held["data"] != 15*gib || held["space"] != 10*gib {
		t.Fatalf("%v", held)
	}
	// Never more than was checked.
	if err := ask(id, 40*gib, 0); err != nil || f.heldNow()["data"] != 15*gib {
		t.Fatalf("%v, %v", err, f.heldNow())
	}
	if err := ask(id, 2*gib, 5*gib); err != nil || f.heldNow()["data"] != 7*gib || f.heldNow()["space"] != 2*gib {
		t.Fatalf("%v, %v", err, f.heldNow())
	}
	if err := ask(id, 0, 0); err != nil || len(f.heldNow()) != 0 {
		t.Fatalf("%v, %v", err, f.heldNow())
	}
	// The room gone meanwhile is told at the next question.
	if err := ask(id, gib, 0); err != nil {
		t.Fatal(err)
	}
	f.set("data", gib)
	eventually(t, "not told", func() bool { return ask(id, gib, 0) == errRoomGone })
	f.set("data", 30*gib)
	// The interface gone, nothing stays.
	former := roomAskedLasts
	roomAskedLasts = 20 * time.Millisecond
	defer func() { roomAskedLasts = former }()
	if err := ask(id, gib, 0); err != nil {
		t.Fatal(err)
	}
	eventually(t, "still held", func() bool { return len(f.heldNow()) == 0 })
	roomAskedLasts = former
	ids := []string{}
	for i := range roomAskedMost {
		ids = append(ids, strings.Repeat(string(rune('0'+i)), 64))
		if err := ask(ids[i], 1, 0); err != nil {
			t.Fatal(err)
		}
	}
	if ask(id, 1, 0) == nil {
		t.Fatal("holds without bound")
	}
	for _, id := range ids {
		_ = ask(id, 0, 0)
	}
}

// An update refused is told once the room is back, once; another refusal is
// not kept.
func TestRoomUpdateWaits(t *testing.T) {
	f := newTestRoom(t, 5*gib, 100*gib)
	id := strings.Repeat("b", 64)
	if f.ask(&agentv1.RoomHold{Id: id, OwnBytes: 10 * gib}) == nil || f.waiting() {
		t.Fatal("a person's own request kept")
	}
	for range 3 {
		if f.ask(&agentv1.RoomHold{Id: id, OwnBytes: 10 * gib, Update: true}) == nil {
			t.Fatal("taken")
		}
	}
	f.recheck()
	if !f.waiting() || f.told() != 1 {
		t.Fatalf("waiting %v, told %d times", f.waiting(), f.told())
	}
	f.set("data", 12*gib-1)
	f.recheck()
	if !f.waiting() {
		t.Fatal("told before it fits")
	}
	f.set("data", 12*gib)
	f.recheck()
	f.recheck()
	if f.waiting() || f.told() != 2 {
		t.Fatalf("waiting %v, told %d times", f.waiting(), f.told())
	}
}

// The requests of a known size are refused before they begin, a change of
// version already begun and what frees room never are.
func TestRoomRefusesWorks(t *testing.T) {
	f := newTestRoom(t, 100*gib, 2*gib)
	r := newStorageRoom("data", func() string { return "space" }, func() {})
	r.read = f.read
	var asked []agentv1.Action
	begun := false
	call := withStorageRoom(func(_ context.Context, r *agentv1.Request) *agentv1.Response {
		asked = append(asked, r.Action)
		if r.Action != agentv1.Action_ACTION_SNAPSHOT && r.Action != agentv1.Action_ACTION_DROP_PREVIOUS_ISLET && !begun && len(f.heldNow()) == 0 {
			t.Error("nothing held meanwhile")
		}
		return &agentv1.Response{}
	}, r, func(string) bool { return begun })
	do := func(a agentv1.Action) agentv1.ErrorCode {
		asked = nil
		return call(t.Context(), &agentv1.Request{Action: a}).GetErrorCode()
	}
	works := []agentv1.Action{agentv1.Action_ACTION_ADD_ISLET, agentv1.Action_ACTION_MANAGED_ISLET_CREATE, agentv1.Action_ACTION_MANAGED_ISLET_RESET,
		agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE}
	for _, a := range works {
		if code := do(a); code != agentv1.ErrorCode_ERROR_CODE_NO_ROOM || slices.Contains(asked, a) {
			t.Errorf("%s: %s, asked %v", a, code, asked)
		}
	}
	drop := agentv1.Action_ACTION_DROP_PREVIOUS_ISLET
	if do(drop) != 0 || !slices.Contains(asked, drop) {
		t.Fatal("what frees room refused")
	}
	begun = true
	if a := agentv1.Action_ACTION_MANAGED_ISLET_SWITCH_VERSION; do(a) != 0 || !slices.Contains(asked, a) {
		t.Fatal("a change of version begun left in the middle")
	}
	begun = false
	f.set("space", 3*gib)
	for _, a := range works {
		if code := do(a); code != 0 || !slices.Contains(asked, a) {
			t.Errorf("%s with room: %s", a, code)
		}
	}
}

// The copy of an image: refused, or stopped as the room goes, nothing left
// of it.
func TestRoomImageCopy(t *testing.T) {
	f := newTestRoom(t, 5*gib, 100*gib)
	k := &imageKeeper{}
	dir := t.TempDir()
	partial := filepath.Join(dir, "partial")
	keep := func(size int64) *agentv1.IsletImageKeep {
		return k.keepScoped("", dir, "x", size, f.common(uint64(size)), func() bool { return false }, func(ctx context.Context, _ func(int64)) error {
			if err := os.WriteFile(partial, nil, 0o600); err != nil {
				return err
			}
			defer os.Remove(partial)
			<-ctx.Done()
			return ctx.Err()
		})
	}
	if s := keep(int64(4 * gib)); !s.Finished || s.ErrorCode != agentv1.ErrorCode_ERROR_CODE_NO_ROOM {
		t.Fatalf("begun: %v", s)
	}
	if s := keep(int64(gib)); s.Finished {
		t.Fatalf("refused: %v", s)
	}
	f.set("data", gib)
	var s *agentv1.IsletImageKeep
	eventually(t, "not stopped", func() bool { s = keep(int64(gib)); return s.Finished })
	if s.ErrorCode != agentv1.ErrorCode_ERROR_CODE_NO_ROOM || s.Error != errRoomGone.Error() {
		t.Fatal(s)
	}
	if _, err := os.Stat(partial); !os.IsNotExist(err) {
		t.Fatal("a partial copy stays")
	}
}

// An import refused before any person is prepared, the room of all of them
// counted at once.
func TestRoomImportWhole(t *testing.T) {
	to, _ := computer(t, fakeKey{})
	f := newTestRoom(t, 5*gib, 100*gib)
	person := func(key string) policybundle.Person {
		return policybundle.Person{Key: key, Name: key, Settings: true,
			Activation: &policybundle.Activation{Streams: []policybundle.SealedStream{{Name: key, Size: int64(2 * gib)}}}}
	}
	a := policybundle.Archive{Purpose: "restore", People: []policybundle.Person{person("alice"), person("lucie")}}
	s := summary(a)
	s.Apply = true
	prepared := 0
	failure := errors.New("stopped here")
	prepare := func(context.Context, string, policybundle.Person) error { prepared++; return failure }
	if err := to.applyArchive(t.Context(), a, s, &referenceOmissions{}, prepare); roomError(err) == nil || prepared != 0 {
		t.Fatalf("%v, %d prepared", err, prepared)
	}
	f.set("data", 6*gib)
	if err := to.applyArchive(t.Context(), a, s, &referenceOmissions{}, prepare); !errors.Is(err, failure) || prepared != 1 {
		t.Fatalf("%v, %d prepared", err, prepared)
	}
}

// A send refused before it begins, or stopped as the room goes.
func TestRoomSend(t *testing.T) {
	s, relays := testSends(t)
	f := newTestRoom(t, 100*gib, 2*gib)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	fs := offer("internet", "travail")
	if err := s.send(fs); roomError(err) == nil || len(s.sends) != 0 {
		t.Fatalf("begun: %v", err)
	}
	f.set("space", 50*gib)
	if err := s.send(fs); err != nil {
		t.Fatal(err)
	}
	r := <-relays
	f.set("space", gib)
	<-r.killed
	waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Outcome == agentv1.FileSendState_OUTCOME_NO_SPACE })
	eventually(t, "still held", func() bool { return len(f.heldNow()) == 0 })
}
