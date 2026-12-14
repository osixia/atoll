package preferences

import (
	"path/filepath"
	"testing"
)

// The waves drift by default; still or hidden, the choice is kept.
func TestWavesKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if s.Waves() != (Waves{}) {
		t.Fatalf("default %v", s.Waves())
	}
	for _, w := range []Waves{{Still: true}, {Hidden: true}, {}} {
		if err := s.SetWaves(w); err != nil {
			t.Fatal(err)
		}
		if got := Load(path).Waves(); got != w {
			t.Fatalf("kept %v, want %v", got, w)
		}
	}
}
