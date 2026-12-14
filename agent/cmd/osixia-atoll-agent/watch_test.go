package main

import (
	"context"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

func TestWatchWaitsForAChange(t *testing.T) {
	c := newChanges()
	call := withWatch(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, c)
	first := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if first.Instance == 0 {
		t.Fatal("no instance")
	}
	// Another instance, or a change missed: at once.
	start := time.Now()
	call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_WATCH, Instance: first.Instance + 2, Revision: first.Revision})
	if time.Since(start) > time.Second {
		t.Fatal("waited for an instance it did not read")
	}
	done := make(chan *agentv1.Response)
	go func() {
		done <- call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_WATCH, Instance: first.Instance, Revision: first.Revision})
	}()
	select {
	case <-done:
		t.Fatal("answered without a change")
	case <-time.After(50 * time.Millisecond):
	}
	// An action that changes something wakes it, with a later revision.
	acted := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_CAPTURE})
	select {
	case r := <-done:
		if r.Revision <= first.Revision || acted.Revision != first.Revision {
			t.Fatalf("revisions: first %d, action %d, watch %d", first.Revision, acted.Revision, r.Revision)
		}
	case <-time.After(time.Second):
		t.Fatal("a change did not wake the watch")
	}
	// A read changes nothing.
	before, _ := c.now()
	call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_POLICY})
	if after, _ := c.now(); after != before {
		t.Fatal("a read counted as a change")
	}
}

func TestWatchIsBounded(t *testing.T) {
	c := newChanges()
	c.waiting = maxWatchers
	start := time.Now()
	c.wait(context.Background(), c.instance, c.revision)
	if time.Since(start) > time.Second {
		t.Fatal("a watch beyond the bound waited")
	}
}

func TestWatchChecksScreenAfterWaiting(t *testing.T) {
	changes := newChanges()
	seat := &fakeScreen{shown: true}
	call := withWatch(withScreen(seat, fixedAccount(1000), func(context.Context) (int32, bool) { return 42, true },
		func(context.Context, *agentv1.Request) *agentv1.Response {
			return &agentv1.Response{Instance: 1}
		}), changes)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan *agentv1.Response, 1)
	go func() {
		done <- call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_WATCH, Instance: changes.instance})
	}()
	for {
		changes.mu.Lock()
		waiting := changes.waiting
		changes.mu.Unlock()
		if waiting == 1 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("watch did not wait")
		case <-time.After(time.Millisecond):
		}
	}
	seat.shown = false
	changes.bump()
	select {
	case r := <-done:
		if r.Error != errNotOnScreen {
			t.Fatalf("watch was served after the session left the screen: %v", r)
		}
	case <-ctx.Done():
		t.Fatal("watch did not wake")
	}
}
