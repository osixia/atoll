package preferences

import (
	"path/filepath"
	"testing"
)

// The cards are those of Atoll by default; sober, the choice is kept; an
// unknown look is refused.
func TestHomeCardsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.json")
	s := Load(path)
	if s.HomeCards() != CardsAtoll {
		t.Fatalf("default %q", s.HomeCards())
	}
	if err := s.SetHomeCards(CardsSober); err != nil {
		t.Fatal(err)
	}
	if got := Load(path).HomeCards(); got != CardsSober {
		t.Fatalf("kept %q", got)
	}
	if err := s.SetHomeCards("flashy"); err == nil || Load(path).HomeCards() != CardsSober {
		t.Fatal("an unknown look accepted")
	}
}
