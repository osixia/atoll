package main

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/enrollment"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/orgfile"
)

// removedOnRead is a key taken out while a file is read on it.
type removedOnRead struct{ *testKeys }

func (k removedOnRead) ReadPart(bus, path string, offset uint64, length uint32) ([]byte, error) {
	delete(k.files, bus)
	return nil, errors.New("La clé n’a pas répondu.")
}

// A key plugged in while the response is awaited: without a response,
// nothing is said, the last failure kept; a response refused is said, a
// key taken out while it is read is a failure; the response of this
// computer is applied.
func TestEnrollmentKeyReadsArrived(t *testing.T) {
	ctx := context.Background()
	e := newTestEnrollment(t)
	k := &enrollmentKeys{}
	k.setDir(e.enrolDir)
	always := func() bool { return true }
	keys := &testKeys{}
	keys.put("1-1", "sda1/"+orgfile.Name, e.file)
	if k.readArrived(keys, e.o, true) {
		t.Fatal("a response found before the request is written")
	}
	if err := k.serve(ctx, writeRequest, keys, e.o, true, e.orgDir); err != nil {
		t.Fatal(err)
	}

	// Without a response, or without keys: nothing said.
	if k.readArrived(keys, e.o, true) || k.readArrived(nil, e.o, true) {
		t.Fatal("found without a response")
	}
	if v := k.view(e.o, always); v.Step != agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE || v.Error != "" || v.Reading {
		t.Fatalf("view without a response: %v", v)
	}

	// A response for another computer: refused, said.
	keys.put("1-2", "sda1/junk.atollrsp", []byte("not a response"))
	if !k.readArrived(keys, e.o, true) {
		t.Fatal("a response not found")
	}
	refused := k.view(e.o, always).Error
	if refused == "" {
		t.Fatal("refusal not said")
	}
	// A key without a response after it: the refusal stays.
	delete(keys.files, "1-2")
	if k.readArrived(keys, e.o, true) || k.view(e.o, always).Error != refused {
		t.Fatal("the refusal changed by a key without a response")
	}

	// Taken out while read: a failure, said.
	_, request, err := e.o.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	keys.put("1-3", "sda1/mine.atollrsp", e.respond(t, request))
	if !k.readArrived(removedOnRead{keys}, e.o, true) {
		t.Fatal("a response not found")
	}
	if v := k.view(e.o, always); v.Error != errEnrollmentRemoved.Error() || v.Reading || e.o.Phase() != enrollment.PhasePending {
		t.Fatalf("view once taken out: %v", v)
	}

	// Not eligible: not read.
	keys.put("1-3", "sda1/mine.atollrsp", e.respond(t, request))
	if k.readArrived(keys, e.o, false) || e.o.Phase() != enrollment.PhasePending {
		t.Fatal("read on a computer not eligible")
	}
	// Plugged in again: applied, the computer ready.
	if !k.readArrived(keys, e.o, true) {
		t.Fatal("its response not found")
	}
	if v := k.view(e.o, always); e.o.Phase() != enrollment.PhaseApplied || v.Step != agentv1.EnrollmentStep_ENROLLMENT_STEP_READY || v.Error != "" || v.Reading {
		t.Fatalf("not ready: %v", v)
	}
	if k.readArrived(keys, e.o, true) {
		t.Fatal("read again once applied")
	}
}

// fakeKeys drives keyFollow: the keys plugged in, whether the response is
// awaited, and the readings, each found or not.
type fakeKeys struct {
	mu       sync.Mutex
	names    []string
	next     chan struct{}
	changed  chan struct{}
	awaiting bool
	done     bool
	found    bool
	reads    int
	// unplug takes the keys out at the first reading.
	unplug bool
}

// plug sets the keys plugged in and tells it.
func (f *fakeKeys) plug(names ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.names = names
	close(f.next)
	f.next = make(chan struct{})
}

func (f *fakeKeys) readings() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

func (f *fakeKeys) follow() keyFollow {
	return keyFollow{
		over:     func() bool { return f.done },
		awaiting: func() bool { return f.awaiting },
		present: func() ([]string, <-chan struct{}) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return slices.Clone(f.names), f.next
		},
		changed: func() <-chan struct{} { return f.changed },
		read: func() bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.reads++
			if f.unplug {
				f.names = nil
			}
			return f.found
		},
		tries: []time.Duration{0, 0, 0},
		sleep: func(ctx context.Context, d time.Duration) bool { return ctx.Err() == nil },
	}
}

// The readings of keyFollow: up to three for a key plugged in, stopped
// once a response is found or the key is gone; none for the keys there
// when the wait begins, nor while the response is not awaited.
func TestKeyFollowReadsArrivals(t *testing.T) {
	step := func(f *fakeKeys, change func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		finished := make(chan struct{})
		f.changed, f.next = make(chan struct{}), make(chan struct{})
		follow := f.follow()
		go func() { follow.run(ctx); close(finished) }()
		// Let the loop settle, then make the change and stop it.
		time.Sleep(20 * time.Millisecond)
		if change != nil {
			change()
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
		<-finished
	}

	f := &fakeKeys{}
	step(f, func() { f.plug("usbvm:1-1:1") })
	if f.readings() != 0 {
		t.Fatalf("read while not awaited: %d", f.reads)
	}

	f = &fakeKeys{names: []string{"usbvm:1-1:1"}, awaiting: true}
	step(f, nil)
	if f.readings() != 0 {
		t.Fatalf("keys there when the wait begins: %d readings", f.reads)
	}

	f = &fakeKeys{awaiting: true}
	step(f, func() { f.plug("usbvm:1-2:2") })
	if f.readings() != 3 {
		t.Fatalf("a key without a response: %d readings", f.reads)
	}

	f = &fakeKeys{awaiting: true, found: true}
	step(f, func() { f.plug("usbvm:1-2:2") })
	if f.readings() != 1 {
		t.Fatalf("a response found: %d readings", f.reads)
	}

	f = &fakeKeys{awaiting: true, unplug: true}
	step(f, func() { f.plug("usbvm:1-2:2") })
	if f.readings() != 1 {
		t.Fatalf("a key taken out: %d readings", f.reads)
	}

	f = &fakeKeys{awaiting: true, done: true, names: []string{"usbvm:1-1:1"}}
	step(f, nil)
	if f.readings() != 0 {
		t.Fatal("read once the enrollment is over")
	}
}
