package sysvm

import (
	"testing"
	"time"
)

// A VM that keeps failing is started again without end, ever more slowly up
// to RestartMax; a run that lasted starts the spacing over.
func TestRestartsSpaceOut(t *testing.T) {
	var r Restarts
	var got []time.Duration
	for range 8 {
		got = append(got, r.After(time.Now()))
	}
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, time.Minute, time.Minute, time.Minute}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("delays %v, want %v", got, want)
		}
	}
	if d := r.After(time.Now().Add(-Stable)); d != RestartFirst {
		t.Fatalf("after a stable run: %v", d)
	}
	r.After(time.Now())
	r.Reset()
	if d := r.After(time.Now()); d != RestartFirst {
		t.Fatalf("after Reset: %v", d)
	}
}
