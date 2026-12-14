package main

import "testing"

func TestReleaseSequence(t *testing.T) {
	for version, want := range map[string]uint64{"0.0.1": 1, "0.1.0": 1_000, "1.2.3": 1_002_003, "999.999.999": 999_999_999} {
		if got, err := releaseSequence(version); err != nil || got != want {
			t.Errorf("%s: %d, %v; want %d", version, got, err, want)
		}
	}
	for _, version := range []string{"0.0.0", "1.1000.0", "1.0.1000", "1000.0.0", "01.2.3", "1.02.3", "1.2", "1.2.3-dev+abc", "v1.2.3", ""} {
		if _, err := releaseSequence(version); err == nil {
			t.Errorf("%q accepted", version)
		}
	}
	// The sequence grows with the version.
	previous := uint64(0)
	for _, version := range []string{"0.9.999", "0.10.0", "1.0.0", "1.0.1", "1.1.0", "2.0.0"} {
		got, _ := releaseSequence(version)
		if got <= previous {
			t.Errorf("%s: %d after %d", version, got, previous)
		}
		previous = got
	}
}

func TestCheckRelease(t *testing.T) {
	for _, c := range []struct {
		dev      bool
		version  string
		sequence uint64
		ok       bool
	}{
		{true, "0.1.0-dev+0123456789ab", 0, true},
		{true, "dev+0123456789ab", 0, true},
		// A release is never signed in development, with the key of the
		// computer and the clock.
		{true, "0.1.0", 0, false},
		{true, "0.1.0", 1_000, false},
		{false, "0.1.0", 1_000, true},
		// Outside development: explicit, and the sequence of the version.
		{false, "0.1.0", 0, false},
		{false, "0.1.0", 1_001, false},
		{false, "0.1.0-dev+0123456789ab", 1_000, false},
		{false, "", 1, false},
	} {
		if err := checkRelease(c.dev, c.version, c.sequence); (err == nil) != c.ok {
			t.Errorf("development %v, %q, %d: %v", c.dev, c.version, c.sequence, err)
		}
	}
}
