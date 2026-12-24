package main

import (
	"testing"
	"time"

	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
)

// The computer waits longer before it turns off only when the end of the
// installation also warns of a weaker protection.
func TestOffAfter(t *testing.T) {
	org := &installv1.Organization{Name: "Exemple"}
	for name, c := range map[string]struct {
		st   *installv1.State
		want time.Duration
	}{
		"weaker":          {&installv1.State{Organization: org}, 62 * time.Second},
		"strong":          {&installv1.State{Organization: org, Strong: true}, 17 * time.Second},
		"no organisation": {&installv1.State{}, 17 * time.Second},
		"repaired":        {&installv1.State{Organization: org, Repaired: true}, 17 * time.Second},
	} {
		if got := offAfter(c.st); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
