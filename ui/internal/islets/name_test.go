package islets

import (
	"os"
	"path/filepath"
	"testing"
)

func TestName(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "a1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a1", recordFile), []byte(`{"id":"a1","name":"Travail"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := Name(dir, "a1"); n != "Travail" {
		t.Errorf("%q", n)
	}
	// Unknown, or not the name of a directory of dir: no name.
	for _, id := range []string{"", "b2", "../a1", "a1/..", ".", ".."} {
		if n := Name(dir, id); n != "" {
			t.Errorf("%q: %q", id, n)
		}
	}
}
