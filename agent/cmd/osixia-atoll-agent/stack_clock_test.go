package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/osixia/atoll/agent/internal/netvm"
)

type fakeClocked struct {
	given atomic.Int32
	err   error
}

func (f *fakeClocked) GiveClock(context.Context) error { f.given.Add(1); return f.err }

// Every VM that runs gets the time, one that fails or does not run aside.
func TestGiveClock(t *testing.T) {
	failing, other := &fakeClocked{err: errors.New("gone")}, &fakeClocked{}
	var stopped *netvm.Manager
	giveClock(t.Context(), map[string]clocked{"network": stopped, "VPN": failing, "firewall": other})
	if failing.given.Load() != 1 || other.given.Load() != 1 {
		t.Fatalf("given %d and %d times", failing.given.Load(), other.given.Load())
	}
}
