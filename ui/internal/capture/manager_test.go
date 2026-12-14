package capture

import (
	"testing"
	"time"
)

func TestGateOpensOnlyOnACurrentDecision(t *testing.T) {
	for _, c := range []struct {
		name    string
		choice  bool
		allowed []string
		left    time.Duration
		target  string
		want    bool
	}{
		{"allowed", true, []string{"debian"}, time.Second, "mic", true},
		{"no decision of the agent", false, []string{"debian"}, time.Second, "mic", false},
		{"another islet", true, []string{"ubuntu"}, time.Second, "mic", false},
		{"lease over", true, []string{"debian"}, 0, "mic", false},
		{"no microphone", true, []string{"debian"}, time.Second, "", false},
	} {
		if got := opens(c.choice, c.allowed, c.left, "debian", c.target); got != c.want {
			t.Errorf("%s: %t", c.name, got)
		}
	}
}

// Without any decision yet, the lease is over: nothing opens.
func TestNoDecisionNoLease(t *testing.T) {
	var m Manager
	if left := Lease - time.Since(m.decidedAt); left > 0 {
		t.Fatal("a manager without decision has a lease")
	}
	m.Decided(true, []string{"debian"})
	if left := Lease - time.Since(m.decidedAt); left <= 0 || left > Lease {
		t.Fatal("a decision gives no lease")
	}
}
