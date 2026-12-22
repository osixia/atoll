package policystore

import (
	"os"
	"path/filepath"
	"testing"
)

// A configuration of the organisation written with a setting it no longer
// has does not refuse the start: the setting is left out, the rest kept.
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
	if err := os.WriteFile(filepath.Join(dir, organizationFile), []byte(`{"name":"Exemple","unknown":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("an unknown setting read")
	}
}
