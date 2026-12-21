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
	// islet-00000001 runs and follows its stop; islet-00000002 is paused and ignores it;
	// islet-00000003 is off.
	states := map[string]string{"islet-00000001": "1", "islet-00000002": "3", "islet-00000003": "5"}
	m := &managedIslets{domain: func(_ context.Context, id, _ string) (func(context.Context, string) ([]byte, error), error) {
		return func(_ context.Context, command string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if command != "domstats" {
				commands[id] = append(commands[id], command)
			}
			switch {
			case command == "destroy", command == "shutdown" && id == "islet-00000001":
				states[id] = "5"
			case command == "resume":
				states[id] = "1"
			}
			return []byte("state.state=" + states[id] + "\n"), nil
		}, nil
	}}
	for i, id := range []string{"islet-00000001", "islet-00000002", "islet-00000003"} {
		if err := m.register(id + "=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee" + string(rune('0'+i)) + "=p1"); err != nil {
			t.Fatal(err)
		}
		m.registered(id).ready.Store(true)
	}
	l := newStationLock(nil, nil, nil)
	times := map[string]time.Duration{"islet-00000001": time.Minute, "islet-00000002": 50 * time.Millisecond, "islet-00000003": time.Minute}
	done := make(chan struct{})
	go func() { m.closeUnattended(context.Background(), l, times, time.Now().Add); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the islets not closed")
	}
	mu.Lock()
	defer mu.Unlock()
	if got := commands["islet-00000001"]; !slices.Contains(got, "shutdown") || slices.Contains(got, "destroy") {
		t.Fatalf("islet-00000001: %v", got)
	}
	if got := commands["islet-00000002"]; !slices.Contains(got, "resume") || !slices.Contains(got, "shutdown") || got[len(got)-1] != "destroy" {
		t.Fatalf("islet-00000002: %v", got)
	}
	for _, c := range commands["islet-00000003"] {
		if c == "shutdown" || c == "destroy" || c == "resume" {
			t.Fatalf("islet-00000003, off, touched: %v", commands["islet-00000003"])
		}
	}
}

func TestLongestOpen(t *testing.T) {
	const linux = 30 * time.Second
	const windows = 5 * time.Minute
	times := map[string]time.Duration{"islet-00000001": linux, "islet-00000002": windows}
	const running = "Domain: 'osixia-atoll-islet-00000001'\nstate.state=1\n"
	const second = "Domain: 'osixia-atoll-islet-00000002'\nstate.state="
	for _, tc := range []struct {
		states string
		err    error
		want   time.Duration
	}{
		{running + second + "5", nil, linux},
		{running, nil, linux},
		{second + "5", nil, 0},
		{running + second + "3", nil, windows},
		{running + second + "?", nil, windows},
		{"", context.DeadlineExceeded, windows},
	} {
		if got := longestOpen(times, tc.states, tc.err); got != tc.want {
			t.Errorf("%q, %v: got %v, want %v", tc.states, tc.err, got, tc.want)
		}
	}
}
