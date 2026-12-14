package policy

import (
	"strings"
	"testing"
)

func name(value string, imposed bool) *Setting[string] {
	return &Setting[string]{Value: value, Imposed: imposed}
}

// Parse refuses what is unknown, repeated after the end or too large.
func TestParseStrict(t *testing.T) {
	for data, ok := range map[string]bool{
		`{}`:                         true,
		`{"welcome":{"value":true}}`: true,
		`{"unknown":1}`:              false,
		`{} {}`:                      false,
		`{"welcome":{"value":true}`:  false,
	} {
		if _, err := Parse([]byte(data)); (err == nil) != ok {
			t.Errorf("%s: %v", data, err)
		}
	}
	if _, err := Parse([]byte(`{"defaultIslet":{"value":"` + strings.Repeat("a", MaxSize) + `"}}`)); err == nil {
		t.Error("oversized policy accepted")
	}
}

// Imposing all at once imposes each setting.
func TestNormalizedImposesAll(t *testing.T) {
	if n := (Policy{Imposed: true, Microphone: &Setting[Permission]{Value: true}}).Normalized(); !n.Microphone.Imposed {
		t.Fatal("imposing all forgot the microphone")
	}
}
