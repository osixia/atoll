package policy

import (
	"fmt"
	"slices"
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
			if name == "updateDownloadMiB" && bad == "0" {
				continue
			}
			doc := fmt.Sprintf(`{"%s":{"value":%s}}`, name, bad)
			if _, err := ParseComputer([]byte(doc)); err == nil {
				t.Fatalf("accepted %s", doc)
			}
		}
	}
}

func TestUnlimitedDownloadRequiresExplicitZero(t *testing.T) {
	if choices := (Computer{}).Limits()["updateDownloadMiB"].Choices; !slices.Equal(choices, []int{1, 2, 4, 8, 16, 32, 64, 0}) {
		t.Fatalf("download choices: %v", choices)
	}
	if _, err := ParseComputer([]byte(`{"updateDownloadMiB":{}}`)); err == nil {
		t.Fatal("missing value disabled the limit")
	}
	c, err := ParseComputer([]byte(`{"updateDownloadMiB":{"value":0}}`))
	if err != nil || c.DownloadMiBPerSecond() != 0 {
		t.Fatal("explicit unlimited", err)
	}
	if (Computer{}).DownloadMiBPerSecond() != 2 {
		t.Fatal("default changed")
	}
}
