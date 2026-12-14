package personal

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// useGate gives each test a door of its own, open.
func useGate(t *testing.T) {
	t.Helper()
	former := gate
	gate = newDoor()
	t.Setenv(envAside, "")
	t.Cleanup(func() { gate = former })
}

// The closing waits for the access under way, refuses the new ones at
// once, and cancels those that can stop.
func TestCloseWaitsForTheAccessUnderWay(t *testing.T) {
	useGate(t)
	leave, err := Use()
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop, err := Enter(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- CloseDoor(context.Background()) }()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a stoppable access not cancelled at the closing")
	}
	stop()
	select {
	case err := <-closed:
		t.Fatalf("closed before the access ended: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if _, err := Use(); !errors.Is(err, ErrSetAside) {
		t.Fatalf("access while closing: %v", err)
	}
	leave()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the closing never ended")
	}
	if !DoorClosed() {
		t.Fatal("not closed")
	}
}

func TestClosedRefusesAtOnceThenOpens(t *testing.T) {
	useGate(t)
	if err := CloseDoor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Enter(context.Background()); !errors.Is(err, ErrSetAside) {
		t.Fatalf("access while closed: %v", err)
	}
	ran := make(chan struct{}, 2)
	Later("task", func() { ran <- struct{}{} })
	Later("task", func() { ran <- struct{}{} })
	select {
	case <-ran:
		t.Fatal("ran while closed")
	case <-time.After(20 * time.Millisecond):
	}
	OpenDoor()
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("not run at the opening")
	}
	select {
	case <-ran:
		t.Fatal("run twice for one key")
	case <-time.After(20 * time.Millisecond):
	}
	leave, err := Use()
	if err != nil {
		t.Fatal(err)
	}
	leave()
}

// A write while closed waits, the last value winning, and is written at
// the opening; open, at once.
func TestKeptWaitsForTheOpening(t *testing.T) {
	useGate(t)
	var mu sync.Mutex
	var written []string
	wrote := make(chan struct{}, 4)
	k := &Kept{Name: "test", Write: func(data []byte) error {
		mu.Lock()
		written = append(written, string(data))
		mu.Unlock()
		wrote <- struct{}{}
		return nil
	}}
	if err := k.Save(1, []byte("a")); err != nil {
		t.Fatal(err)
	}
	<-wrote
	if err := CloseDoor(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := k.Save(2, []byte("b")); err != nil {
		t.Fatal(err)
	}
	if err := k.Save(3, []byte("c")); err != nil {
		t.Fatal(err)
	}
	// An older value, saved late, never passes a newer one.
	if err := k.Save(2, []byte("b")); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(written) != 1 {
		t.Fatalf("written while closed: %q", written)
	}
	mu.Unlock()
	OpenDoor()
	select {
	case <-wrote:
	case <-time.After(5 * time.Second):
		t.Fatal("not written at the opening")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(written) != 2 || written[1] != "c" {
		t.Fatalf("written %q, not the last value", written)
	}
}

// A window started while the computer is locked reads nothing of the space
// until the state of the bars opens it.
func TestInheritClosedWhileLocked(t *testing.T) {
	useGate(t)
	t.Setenv(envAside, "1")
	t.Setenv(envPerson, "")
	Inherit()
	if !DoorClosed() {
		t.Fatal("open in a window started while locked")
	}
	var opened atomic.Bool
	Later("x", func() { opened.Store(true) })
	SetAside(false)
	if DoorClosed() {
		t.Fatal("not opened by the state of the bars")
	}
}
