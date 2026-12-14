package main

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"
)

// Nobody there, each islet is asked to stop cleanly, a paused one resumed
// first, and cut at the end of its time; one already off is left.
func TestCloseUnattended(t *testing.T) {
	closePoll = time.Millisecond
	defer func() { closePoll = 500 * time.Millisecond }()
	var mu sync.Mutex
	commands := map[string][]string{}
	// islet-1 runs and follows its stop; islet-2 is paused and ignores it;
	// islet-3 is off.
	states := map[string]string{"islet-1": "1", "islet-2": "3", "islet-3": "5"}
	m := &managedIslets{domain: func(_ context.Context, id, _ string) (func(context.Context, string) ([]byte, error), error) {
		return func(_ context.Context, command string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if command != "domstats" {
				commands[id] = append(commands[id], command)
			}
			switch {
			case command == "destroy", command == "shutdown" && id == "islet-1":
				states[id] = "5"
			case command == "resume":
				states[id] = "1"
			}
			return []byte("state.state=" + states[id] + "\n"), nil
		}, nil
	}}
	for i, id := range []string{"islet-1", "islet-2", "islet-3"} {
		if err := m.register(id + "=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee" + string(rune('0'+i)) + "=p1"); err != nil {
			t.Fatal(err)
		}
		m.registered(id).ready.Store(true)
	}
	l := newStationLock(nil, nil, nil)
	times := map[string]time.Duration{"islet-1": time.Minute, "islet-2": 50 * time.Millisecond, "islet-3": time.Minute}
	done := make(chan struct{})
	go func() { m.closeUnattended(context.Background(), l, times); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the islets not closed")
	}
	mu.Lock()
	defer mu.Unlock()
	if got := commands["islet-1"]; !slices.Contains(got, "shutdown") || slices.Contains(got, "destroy") {
		t.Fatalf("islet-1: %v", got)
	}
	if got := commands["islet-2"]; !slices.Contains(got, "resume") || !slices.Contains(got, "shutdown") || got[len(got)-1] != "destroy" {
		t.Fatalf("islet-2: %v", got)
	}
	for _, c := range commands["islet-3"] {
		if c == "shutdown" || c == "destroy" || c == "resume" {
			t.Fatalf("islet-3, off, touched: %v", commands["islet-3"])
		}
	}
}
