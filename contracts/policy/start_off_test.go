package policy

import (
	"strconv"
	"testing"
)

// The start screen waits one of its choices, 15 minutes without a
// configuration; any other value is refused.
func TestStartOff(t *testing.T) {
	if got := (Computer{}).StartOff(); got != 15 {
		t.Fatalf("default %d", got)
	}
	if got := (Computer{StartScreenOff: &Setting[int]{Value: 5}}).StartOff(); got != 5 {
		t.Fatalf("set %d", got)
	}
	for _, c := range []struct {
		minutes int
		ok      bool
	}{{5, true}, {120, true}, {0, false}, {4, false}, {240, false}} {
		if _, err := ParseComputer([]byte(`{"startScreenOff":{"value":` + strconv.Itoa(c.minutes) + `}}`)); (err == nil) != c.ok {
			t.Fatalf("%d minutes: %v", c.minutes, err)
		}
	}
}
