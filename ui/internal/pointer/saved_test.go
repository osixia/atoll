package pointer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSavedChoiceIsReadStrictly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "osixia-atoll", "pointer.json")
	if _, ok := readSaved(path); ok {
		t.Fatal("choice without file")
	}
	want := Settings{LeftHanded: true, Speed: -0.5, NaturalScroll: true}
	if err := writeSaved(path, want); err != nil {
		t.Fatal(err)
	}
	if got, ok := readSaved(path); !ok || got != want {
		t.Fatal(got, ok)
	}
	for _, bad := range []string{`{"speed":2}`, `{"speed":0,"other":true}`, `{} {}`, `[]`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, ok := readSaved(path); ok {
			t.Errorf("%s accepted: %+v", bad, got)
		}
	}
}
