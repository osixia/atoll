package policy

import (
	"fmt"
	"testing"
)

// The delay of the portal page, the interval of the automatic backups and
// the preparation of an update key belong to the policy of the person: her
// own values, bounded, never read from the configuration of the computer.
func TestPersonLimits(t *testing.T) {
	defaults := map[string]int{"portalMinutes": 10, "backupHours": 24}
	var p Policy
	if len(p.Limits()) != len(defaults) {
		t.Fatalf("limits: %v", p.Limits())
	}
	if err := p.SetLimit("adminMinutes", 5); err == nil {
		t.Fatal("a limit of the computer accepted in the policy of a person")
	}
	for name, want := range defaults {
		rule := p.Limits()[name]
		if rule.Value != want {
			t.Fatalf("%s: %+v", name, rule)
		}
		for _, value := range rule.Choices {
			var q Policy
			if err := q.SetLimit(name, value); err != nil || q.Limits()[name].Value != value {
				t.Fatalf("%s %d: %v", name, value, err)
			}
			doc := fmt.Sprintf(`{"%s":{"value":%d}}`, name, value)
			parsed, err := Parse([]byte(doc))
			if err != nil || parsed.Limits()[name].Value != value {
				t.Fatalf("%s: %v", doc, err)
			}
		}
		for _, bad := range []string{"0", "-1", "1.5", "null", "11", "9999"} {
			doc := fmt.Sprintf(`{"%s":{"value":%s}}`, name, bad)
			if _, err := Parse([]byte(doc)); err == nil {
				t.Fatalf("accepted %s", doc)
			}
		}
	}
	p, err := Parse([]byte(`{"portalMinutes":{"value":3},"backupHours":{"value":6,"imposed":true},"prepareUpdateKey":{"value":false}}`))
	if err != nil || p.PortalDurationMinutes() != 3 || p.BackupIntervalHours() != 6 || p.SystemKeyAllowed() {
		t.Fatalf("%+v %v", p, err)
	}
	if !(Policy{}).SystemKeyAllowed() || (Policy{}).PortalDurationMinutes() != 10 || (Policy{}).BackupIntervalHours() != 24 {
		t.Fatal("defaults changed")
	}
	if _, err := Parse([]byte(`{"prepareUpdateKey":{"value":"no"}}`)); err == nil {
		t.Fatal("a key permission that is not a boolean accepted")
	}
	// The MDM may lock each of them, for the person or for everyone.
	if _, err := Parse([]byte(`{"locked":{"portalMinutes":"all","backupHours":"person","prepareUpdateKey":"all"}}`)); err != nil {
		t.Fatal(err)
	}
	// They left the configuration of the computer: read strictly, it no
	// longer knows them.
	for _, key := range []string{"portalMinutes", "backupHours"} {
		if _, err := ParseComputer([]byte(fmt.Sprintf(`{"%s":{"value":5}}`, key))); err == nil {
			t.Fatalf("%s still read in the configuration of the computer", key)
		}
	}
	if _, err := ParseComputer([]byte(`{"prepareUpdateKey":{"value":false}}`)); err == nil {
		t.Fatal("prepareUpdateKey still read in the configuration of the computer")
	}
}
