package capture

import "testing"

func TestGateOpensOnlyOnADecision(t *testing.T) {
	for _, c := range []struct {
		name    string
		choice  bool
		allowed []string
		target  string
		want    bool
	}{
		{"allowed", true, []string{"debian"}, "mic", true},
		{"no decision of the agent", false, []string{"debian"}, "mic", false},
		{"another islet", true, []string{"ubuntu"}, "mic", false},
		{"no microphone", true, []string{"debian"}, "", false},
	} {
		if got := opens(c.choice, c.allowed, "debian", c.target); got != c.want {
			t.Errorf("%s: %t", c.name, got)
		}
	}
}

// The agent gone, its client tells no decision: every gate closes.
func TestNoDecisionClosesGates(t *testing.T) {
	var m Manager
	m.Decided(true, []string{"debian"})
	m.Decided(false, nil)
	if opens(m.choice, m.allowed, "debian", "mic") {
		t.Fatal("a gate opens without decision")
	}
}
