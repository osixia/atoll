package policy

import (
	"fmt"
	"testing"
)

func TestComputerLimits(t *testing.T) {
	defaults := map[string]int{"adminMinutes": 15, "portalMinutes": 10, "backupHours": 24, "updateDownloadMiB": 2, "updateNoticeMinutes": 60}
	var c Computer
	if err := c.SetLimit("unknown", 1); err == nil {
		t.Fatal("unknown limit accepted")
	}
	for name, want := range defaults {
		rule := c.Limits()[name]
		if rule.Value != want {
			t.Fatalf("%s: %+v", name, rule)
		}
		for _, value := range rule.Choices {
			if err := c.SetLimit(name, value); err != nil || c.Limits()[name].Value != value {
				t.Fatalf("%s %d: %v", name, value, err)
			}
			doc := fmt.Sprintf(`{"%s":{"value":%d,"imposed":true}}`, name, value)
			parsed, err := ParseComputer([]byte(doc))
			if err != nil || parsed.Limits()[name].Value != value {
				t.Fatalf("%s: %v", doc, err)
			}
			// Imposed by the administrator, it still changes it.
			if err := parsed.SetLimit(name, want); err != nil || parsed.Limits()[name].Value != want {
				t.Fatalf("%s: %v", doc, err)
			}
		}
		for _, bad := range []string{"0", "-1", "1.5", "null", "9999"} {
			doc := fmt.Sprintf(`{"%s":{"value":%s}}`, name, bad)
			if _, err := ParseComputer([]byte(doc)); err == nil {
				t.Fatalf("accepted %s", doc)
			}
		}
	}
}
