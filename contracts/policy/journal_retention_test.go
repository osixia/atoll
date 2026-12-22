package policy

import (
	"strconv"
	"testing"
)

// The journal keeps one of its choices, a year without a configuration;
// any other value is refused, and the setting is of the computer alone.
func TestJournalRetention(t *testing.T) {
	if got := (Computer{}).JournalDays(); got != 365 {
		t.Fatalf("default %d", got)
	}
	if got := (Computer{JournalRetention: &Setting[int]{Value: 90}}).JournalDays(); got != 90 {
		t.Fatalf("set %d", got)
	}
	for _, c := range []struct {
		days int
		ok   bool
	}{{90, true}, {180, true}, {365, true}, {730, true}, {0, false}, {-1, false}, {30, false}, {3650, false}} {
		if _, err := ParseComputer([]byte(`{"journalRetention":{"value":` + strconv.Itoa(c.days) + `}}`)); (err == nil) != c.ok {
			t.Fatalf("%d days: %v", c.days, err)
		}
	}
	if _, err := ParseComputer([]byte(`{"journalRetention":{"value":90},"locked":{"journalRetention":"all"}}`)); err != nil {
		t.Fatalf("locked: %v", err)
	}
	if _, err := Parse([]byte(`{"journalRetention":{"value":90}}`)); err == nil {
		t.Fatal("read in the policy of a person")
	}
}
