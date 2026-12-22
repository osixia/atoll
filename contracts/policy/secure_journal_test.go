package policy

import "testing"

// secureJournal is of the configuration of the computer alone, off when
// absent, and the MDM may lock it.
func TestSecureJournal(t *testing.T) {
	if c, err := ParseComputer([]byte(`{}`)); err != nil || c.SecureJournalOn() {
		t.Fatalf("absent: %v %v", c.SecureJournalOn(), err)
	}
	c, err := ParseComputer([]byte(`{"secureJournal":{"value":true}}`))
	if err != nil || !c.SecureJournalOn() {
		t.Fatalf("on: %v %v", c.SecureJournalOn(), err)
	}
	if c, err = ParseComputer([]byte(`{"secureJournal":{"value":false}}`)); err != nil || c.SecureJournalOn() {
		t.Fatalf("off: %v", err)
	}
	if _, err := ParseComputer([]byte(`{"secureJournal":{"value":true},"locked":{"secureJournal":"all"}}`)); err != nil {
		t.Fatalf("locked: %v", err)
	}
	if _, err := Parse([]byte(`{"secureJournal":{"value":true}}`)); err == nil {
		t.Fatal("read in the policy of a person")
	}
	if _, err := ParseOrganization([]byte(`{"secureJournal":{"value":true}}`)); err == nil {
		t.Fatal("read in the configuration of the organisation")
	}
}
