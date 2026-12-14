package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadHomeOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	valid := `{"homeGroupOrder":{"value":["2","travail"],"imposed":true},"homeEnvironmentOrder":{"value":["internet","debian"]}}`
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil || !p.HomeGroupsImposed() || p.HomeEnvironmentsImposed() {
		t.Fatalf("independent order settings not read: %+v, %v", p, err)
	}
	for _, invalid := range []string{`{"homeGroupOrder":{"value":["1","1"]}}`, `{"homeGroupOrder":{"value":["0"]}}`, `{"homeGroupOrder":{"value":[""]}}`, `{"homeGroupOrder":{"value":[2]}}`, `{"homeEnvironmentOrder":{"value":["debian","debian"]}}`, `{"homeEnvironmentOrder":{"value":[""]}}`} {
		if err := os.WriteFile(path, []byte(invalid), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("invalid policy accepted: %s", invalid)
		}
	}
}
