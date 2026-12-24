package updater

import (
	"testing"
	"time"
)

func TestHealthRemaining(t *testing.T) {
	const start = int64(time.Hour)
	deadline := start + int64(healthWindow)
	for _, c := range []struct {
		name string
		now  int64
		want time.Duration
	}{
		{"at once", start, healthWindow},
		{"halfway", start + int64(healthWindow)/2, healthWindow / 2},
		{"at its end", deadline, 0},
		{"after", deadline + int64(time.Hour), 0},
		{"another start", int64(time.Minute), 0},
	} {
		if got := healthRemaining(deadline, c.now); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
