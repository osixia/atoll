package policystore

import (
	"os"
	"path/filepath"
	"testing"
)

// A configuration of the organisation written with a setting it no longer
// has refuses neither the start nor the updates: the setting is left out,
// the rest kept.
func TestOrganizationRemovedSetting(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, organizationFile), []byte(`{"name":"Exemple","restrictedDistribution":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("start refused: %v", err)
	}
	if s.Organization().Name != "Exemple" {
		t.Fatalf("organisation: %+v", s.Organization())
	}
	if _, _, err := ReadSystem(dir); err != nil {
		t.Fatalf("updates refused: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, organizationFile), []byte(`{"name":"Exemple","unknown":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("an unknown setting read")
	}
	if _, _, err := ReadSystem(dir); err == nil {
		t.Fatal("an unknown setting read by the updates")
	}
}
