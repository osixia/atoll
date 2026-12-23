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

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

const (
	roomFineLevel = agentv1.StorageRoom_LEVEL_UNSPECIFIED
	roomLowLevel  = agentv1.StorageRoom_LEVEL_LOW
	roomFullLevel = agentv1.StorageRoom_LEVEL_FULL
	gib           = uint64(1 << 30)
)

func TestRoomLevels(t *testing.T) {
	type step struct {
		free uint64
		want agentv1.StorageRoom_Level
	}
	for _, c := range []struct {
		name  string
		whole uint64
		steps []step
	}{
		{"large", 1000 * gib, []step{
			{50 * gib, roomFineLevel}, {50*gib - 1, roomLowLevel}, {55 * gib, roomLowLevel}, {60*gib - 1, roomLowLevel},
			{60 * gib, roomFineLevel}, {55 * gib, roomFineLevel}, {2 * gib, roomLowLevel}, {2*gib - 1, roomFullLevel},
			{3*gib - 1, roomFullLevel}, {3 * gib, roomLowLevel}, {2 * gib, roomLowLevel}, {0, roomFullLevel},
			{55 * gib, roomLowLevel}, {0, roomFullLevel}, {500 * gib, roomFineLevel},
		}},
		// 5 % is 1 GiB: the pause first, never nothing to say before 3 GiB.
		{"small", 20 * gib, []step{
			{2 * gib, roomFineLevel}, {2*gib - 1, roomFullLevel}, {gib, roomFullLevel}, {gib / 2, roomFullLevel},
			{2 * gib, roomFullLevel}, {3*gib - 1, roomFullLevel}, {3 * gib, roomFineLevel},
		}},
		// 6 % is over 3 GiB: little room between the two.
		{"middle", 60 * gib, []step{
			{3 * gib, roomFineLevel}, {3*gib - 1, roomLowLevel}, {2*gib - 1, roomFullLevel}, {3 * gib, roomLowLevel},
			{36*gib/10 - 1, roomLowLevel}, {36 * gib / 10, roomFineLevel},
		}},
	} {
		level := roomFineLevel
		for i, s := range c.steps {
			if level = roomLevel(level, s.free, c.whole); level != s.want {
				t.Errorf("%s, step %d, %d MiB: %s, want %s", c.name, i, s.free>>20, level, s.want)
			}
		}
	}
}

// Data and the space each count against their own size, the one that lacks
// room shown, whatever the other has left.
func TestRoomEachItsSize(t *testing.T) {
	r := newStorageRoom("data", func() string { return "space" }, func() {})
	free := map[string]uint64{}
	whole := map[string]uint64{"data": 2000 * gib, "space": 100 * gib}
	r.read = func(dir string) (uint64, uint64, error) { return free[dir], whole[dir], nil }
	for i, c := range []struct {
		data, space uint64
		want        agentv1.StorageRoom_Level
		shown       uint64
		own         bool
	}{
		// 20 GiB is little on the first, plenty in the second.
		{200 * gib, 20 * gib, roomFineLevel, 0, false},
		{80 * gib, 20 * gib, roomLowLevel, 80 * gib, false},
		{110 * gib, 20 * gib, roomLowLevel, 110 * gib, false},
		{130 * gib, 20 * gib, roomFineLevel, 0, false},
		{130 * gib, 4 * gib, roomLowLevel, 4 * gib, true},
		{90 * gib, 4 * gib, roomLowLevel, 4 * gib, true},
		// Almost none on one is worse than little on the other.
		{90 * gib, gib, roomFullLevel, gib, true},
		{gib, 4 * gib, roomFullLevel, gib, false},
		{130 * gib, 20 * gib, roomFineLevel, 0, false},
	} {
		free["data"], free["space"] = c.data, c.space
		if l := r.look(); l != c.want || l != roomFineLevel && (r.shown != c.shown || r.own != c.own) {
			t.Fatalf("step %d: %s, %d MiB, own %v", i, l, r.shown>>20, r.own)
		}
	}
	// The space closed says nothing more of it.
	free["space"] = gib
	r.look()
	r.space = func() string { return "" }
	if r.look() != roomFineLevel {
		t.Fatal("the space closed still counts")
	}
}

// roomIslets are the two islets of failingIslets, over a virsh that pauses
// and resumes them, with a room the test sets.
type roomIslets struct {
	*failingIslets
	mu          sync.Mutex
	data, space uint64
	whole       uint64
	err         error
	spaceErr    error
}

func newRoomIslets(t *testing.T) *roomIslets {
	f := &roomIslets{failingIslets: newFailingIslets(t), data: 100 * gib, space: 100 * gib, whole: 200 * gib}
	script := `#!/bin/bash
d='` + f.dir + `' uuid="$5"
case "$4" in
domname) cat "$d/$uuid.name" ;;
domstats) echo "state.state=$(cat "$d/$uuid.state")" ;;
dumpxml) cat "$d/$uuid.xml" ;;
domif-setlink) ;;
suspend) [ -e "$d/$uuid.stuck" ] && exit 1; echo 3 > "$d/$uuid.state" ;;
resume) echo 1 > "$d/$uuid.state" ;;
shutdown|destroy) echo 5 > "$d/$uuid.state" ;;
*) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(f.dir, "virsh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	r := newStorageRoom("data", func() string { return "space" }, func() { f.told.Add(1) })
	r.read = func(dir string) (uint64, uint64, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if dir == "space" {
			return f.space, f.whole, f.spaceErr
		}
		return f.data, f.whole, f.err
	}
	f.m.room = r
	f.m.readRoom(t.Context())
	return f
}

func (f *roomIslets) set(data, space uint64) {
	f.mu.Lock()
	f.data, f.space = data, space
	f.mu.Unlock()
}

func (f *roomIslets) step() { f.m.room.step(context.Background(), f.m, f.station) }

func (f *roomIslets) state(i int) string {
	raw, _ := os.ReadFile(filepath.Join(f.dir, f.islets[i].uuid+".state"))
	return strings.TrimSpace(string(raw))
}

func (f *roomIslets) ask(i int, action agentv1.Action) string {
	return f.call(f.t.Context(), &agentv1.Request{Action: action, Environment: f.ids[i]}).GetError()
}

func (f *roomIslets) phase(p agentv1.StationLock_Phase) {
	f.station.mu.Lock()
	f.station.phase = p
	f.station.mu.Unlock()
}

const (
	startIslet = agentv1.Action_ACTION_MANAGED_ISLET_START
	pauseIslet = agentv1.Action_ACTION_MANAGED_ISLET_PAUSE
	closeIslet = agentv1.Action_ACTION_MANAGED_ISLET_SHUTDOWN
)

// Almost no room: every islet is paused, one opens again at a time, and none
// by itself once the room is back.
func TestRoomPausesTheIslets(t *testing.T) {
	f := newRoomIslets(t)
	f.set(5*gib, 100*gib)
	f.step()
	if s := f.m.room.State(); s.GetLevel() != roomLowLevel || s.GetFreeBytes() != 5_000_000_000 || s.GetOwnSpace() || f.state(0)+f.state(1) != "11" {
		t.Fatalf("little room: %v, islets %s %s", s, f.state(0), f.state(1))
	}
	f.set(2*gib-1, 100*gib)
	f.step()
	if s := f.m.room.State(); s.GetLevel() != roomFullLevel || len(s.GetPausedIslets()) != 2 || f.state(0)+f.state(1) != "33" {
		t.Fatalf("almost none: %v, islets %s %s", s, f.state(0), f.state(1))
	}
	if err := f.ask(0, startIslet); err != "" {
		t.Fatal(err)
	}
	f.step()
	if f.state(0) != "1" || !slices.Equal(f.m.room.State().GetPausedIslets(), []string{f.ids[1]}) {
		t.Fatal("the islet opened to free room paused again")
	}
	if err := f.ask(1, startIslet); err != errRoomOther.Error() || f.state(1) != "3" {
		t.Fatalf("a second one: %q", err)
	}
	// The other in its place, once it is paused.
	f.ask(0, pauseIslet)
	if err := f.ask(1, startIslet); err != "" || f.state(1) != "1" {
		t.Fatalf("the other in its place: %q", err)
	}
	// The way back is further: at 2.5 GiB, still one at a time.
	f.set(5*gib/2, 100*gib)
	if err := f.ask(0, startIslet); err != errRoomOther.Error() {
		t.Fatalf("above the way in, under the way out: %q", err)
	}
	f.set(50*gib, 50*gib)
	f.step()
	if f.state(0) != "3" || f.state(1) != "1" {
		t.Fatal("an islet opened by itself")
	}
	if err := f.ask(0, startIslet); err != "" || f.state(0) != "1" || f.m.room.State() != nil {
		t.Fatalf("room back: %q, %v", err, f.m.room.State())
	}
}

// The islet opened to free room is paused again if the room goes on going
// down, each time less far from the end, never beyond.
func TestRoomLastLimit(t *testing.T) {
	f := newRoomIslets(t)
	f.set(100*gib, 3*gib/2)
	f.step()
	if s := f.m.room.State(); s.GetLevel() != roomFullLevel || !s.GetOwnSpace() {
		t.Fatalf("the space full before the computer: %v", s)
	}
	if err := f.ask(0, startIslet); err != "" {
		t.Fatal(err)
	}
	// Its limit is half of what was left, 768 MiB.
	f.set(100*gib, 800<<20)
	if f.step(); f.state(0) != "1" {
		t.Fatal("paused above its limit")
	}
	f.set(100*gib, 700<<20)
	if f.step(); f.state(0) != "3" || len(f.m.room.State().GetPausedIslets()) != 2 {
		t.Fatal("not paused under its limit")
	}
	if err := f.ask(0, startIslet); err != "" {
		t.Fatal(err)
	}
	f.set(100*gib, 400<<20)
	if f.step(); f.state(0) != "1" {
		t.Fatal("paused above its new limit")
	}
	f.set(100*gib, 200<<20)
	if f.step(); f.state(0) != "3" {
		t.Fatal("not paused under its new limit")
	}
	if err := f.ask(0, startIslet); err != errRoomNothing.Error() || f.state(0) != "3" {
		t.Fatalf("no room at all: %q", err)
	}
}

// A room that cannot be read pauses nothing and says so; what is read of it
// still counts when it is less.
func TestRoomUnreadable(t *testing.T) {
	f := newRoomIslets(t)
	f.err, f.spaceErr = errors.New("gone"), errors.New("gone")
	for i := range roomFailures {
		if f.m.room.State().GetUnreadable() {
			t.Fatalf("told after %d readings", i)
		}
		f.step()
	}
	if s := f.m.room.State(); !s.GetUnreadable() || s.GetLevel() != roomFineLevel || f.state(0)+f.state(1) != "11" {
		t.Fatalf("%v, islets %s %s", s, f.state(0), f.state(1))
	}
	f.err = nil
	f.data = gib
	f.step()
	if f.state(0)+f.state(1) != "33" {
		t.Fatal("the computer full, its islets left running because the space is not read")
	}
	f.data = 50 * gib
	f.step()
	if s := f.m.room.State(); s.GetLevel() != roomFullLevel {
		t.Fatal("said better on half a reading")
	}
	f.spaceErr = nil
	f.step()
	if s := f.m.room.State(); s.GetLevel() != roomFineLevel || s.GetUnreadable() {
		t.Fatalf("read again: %v", s)
	}
}

// A pause that fails is tried again, the others paused meanwhile.
func TestRoomPauseFails(t *testing.T) {
	f := newRoomIslets(t)
	f.write(f.islets[0].uuid+".stuck", "")
	f.set(gib, gib)
	f.step()
	if f.state(0) != "1" || f.state(1) != "3" || f.m.room.next() != time.Second {
		t.Fatal("not tried again soon")
	}
	if err := os.Remove(filepath.Join(f.dir, f.islets[0].uuid+".stuck")); err != nil {
		t.Fatal(err)
	}
	f.step()
	if f.state(0) != "3" || f.m.room.next() != roomShown {
		t.Fatal("not paused")
	}
}

// An islet closes cleanly without room, one in pause resumed for it, while
// another is open; the lock and the turning off are left alone.
func TestRoomClosingAndLock(t *testing.T) {
	f := newRoomIslets(t)
	f.set(gib, gib)
	f.step()
	if err := f.ask(0, closeIslet); err != "" || f.state(0) != "5" {
		t.Fatalf("not closed: %q", err)
	}
	f.m.followRun(f.ids[0], f.islets[0], "Stopped Shutdown")
	if slices.Contains(f.m.room.State().GetPausedIslets(), f.ids[0]) {
		t.Fatal("closed, still told paused")
	}
	// Still closing, it runs, and does not keep another from opening.
	f.write(f.islets[0].uuid+".state", "1")
	f.m.room.ran(f.ids[0], true)
	f.m.room.closing(f.ids[0])
	f.step()
	if err := f.ask(1, startIslet); err != "" || f.state(0)+f.state(1) != "11" {
		t.Fatalf("a closing islet paused, or counted: %q", err)
	}
	f.m.room.off(f.ids[0])
	f.m.room.ran(f.ids[0], true)
	for _, p := range []agentv1.StationLock_Phase{agentv1.StationLock_PHASE_LOCKED, agentv1.StationLock_PHASE_OFF} {
		f.phase(p)
		f.step()
		if f.state(0) != "1" {
			t.Fatalf("paused for the room in %s", p)
		}
	}
}

// The room gone during the lock, the unlock opens no islet by itself; there,
// it opens again the one the person had open.
func TestRoomUnlock(t *testing.T) {
	f := newRoomIslets(t)
	lock := func() {
		f.phase(agentv1.StationLock_PHASE_LOCKED)
		if err := f.m.pause(t.Context(), f.station); err != nil {
			t.Fatal(err)
		}
		f.phase(agentv1.StationLock_PHASE_UNSPECIFIED)
	}
	lock()
	f.set(gib, gib)
	if err := f.m.resume(t.Context(), f.station, "alice"); err != nil {
		t.Fatal(err)
	}
	if f.state(0)+f.state(1) != "33" || len(f.m.room.State().GetPausedIslets()) != 2 {
		t.Fatal("resumed without room, or not told")
	}
	if err := f.ask(0, startIslet); err != "" {
		t.Fatal(err)
	}
	lock()
	if err := f.m.resume(t.Context(), f.station, "alice"); err != nil {
		t.Fatal(err)
	}
	if f.state(0)+f.state(1) != "13" {
		t.Fatalf("the islet open before the lock: %s, the other: %s", f.state(0), f.state(1))
	}
}

// QEMU pausing an islet itself on a writing refused is told for what it is.
func TestRoomWritingRefused(t *testing.T) {
	f := newRoomIslets(t)
	f.m.followRun(f.ids[0], f.islets[0], "Suspended I/O Error")
	if f.m.room.State() != nil {
		t.Fatal("another failure told as want of room")
	}
	f.set(0, gib)
	f.m.followRun(f.ids[0], f.islets[0], "Suspended I/O Error")
	if !slices.Equal(f.m.room.State().GetPausedIslets(), []string{f.ids[0]}) {
		t.Fatal("not told")
	}
}

// Nothing is read without an islet running nor anything to show; the
// readings are closer as the room goes down.
func TestRoomReadings(t *testing.T) {
	r := newStorageRoom("data", func() string { return "" }, func() {})
	free := 100 * gib
	r.read = func(string) (uint64, uint64, error) { return free, 200 * gib, nil }
	next := func(f uint64) time.Duration { free = f; r.look(); return r.next() }
	if next(100*gib) != 0 || next(5*gib) != roomShown || next(50*gib) != 0 {
		t.Fatal("without an islet")
	}
	r.ran("a", true)
	previous := roomLatest + 1
	for _, f := range []uint64{200 * gib, 40 * gib, 12 * gib, 4 * gib, 2*gib + 1} {
		if n := next(f); n >= previous {
			t.Fatalf("%d MiB: %v after %v", f>>20, n, previous)
		} else {
			previous = n
		}
	}
	if previous != roomSoonest {
		t.Fatal(previous)
	}
	r.permit["a"] = roomPermit{limit: gib}
	if n := next(gib); n != roomSoonestFull {
		t.Fatal(n)
	}
}

// follow wakes at an islet that runs, and reads nothing while locked.
func TestRoomFollow(t *testing.T) {
	f := newRoomIslets(t)
	f.phase(agentv1.StationLock_PHASE_LOCKED)
	f.set(gib, gib)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.m.room.follow(ctx, f.m, f.station) }()
	time.Sleep(50 * time.Millisecond)
	if f.m.room.State() != nil {
		t.Fatal("read while locked")
	}
	f.phase(agentv1.StationLock_PHASE_UNSPECIFIED)
	f.m.room.wake()
	eventually(t, "not paused", func() bool { return f.state(0)+f.state(1) == "33" })
	cancel()
	<-done
}
