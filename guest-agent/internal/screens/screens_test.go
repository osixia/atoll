package screens

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func keep(t *testing.T, try func(int) error) chan<- int {
	t.Helper()
	previous := ensure
	ensure = try
	ctx, cancel := context.WithCancel(context.Background())
	wanted := make(chan int)
	done := make(chan struct{})
	go func() { Keep(ctx, wanted); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		ensure = previous
	})
	return wanted
}

func TestOneScreenAsksNothing(t *testing.T) {
	var tries atomic.Int32
	wanted := keep(t, func(int) error { tries.Add(1); return nil })
	wanted <- 1
	wanted <- 1
	if tries.Load() != 0 {
		t.Fatalf("%d tries for one screen", tries.Load())
	}
}

func TestTheLastNumberIsTriedOnce(t *testing.T) {
	got := make(chan int, 2)
	wanted := keep(t, func(n int) error { got <- n; return nil })
	wanted <- 2
	wanted <- 3
	if a, b := <-got, <-got; a != 2 || b != 3 {
		t.Fatalf("tried %d then %d", a, b)
	}
	select {
	case n := <-got:
		t.Fatalf("tried %d again after a success", n)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestNoLongerWantedStopsTheRetries(t *testing.T) {
	got := make(chan int, 4)
	wanted := keep(t, func(n int) error { got <- n; return errors.New("locked") })
	wanted <- 2
	<-got
	// Back to one screen: the retry planned finds nothing to do.
	wanted <- 1
	select {
	case n := <-got:
		t.Fatalf("tried %d for one screen", n)
	case <-time.After(50 * time.Millisecond):
	}
}
