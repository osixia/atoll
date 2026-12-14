package backups

import (
	"context"
	"testing"
)

// The oldest automatic points go beyond the number kept; those made by
// hand stay.
func TestAutomaticKeepsTheLatest(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	manual, err := s.Create(ctx, "À la main")
	if err != nil {
		t.Fatal(err)
	}
	var made []Point
	for range 3 {
		p, err := s.CreateAutomatic(ctx, 2)
		if err != nil {
			t.Fatal(err)
		}
		made = append(made, p)
	}
	points, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	automatic := 0
	for _, p := range points {
		ids[p.ID] = true
		if p.Automatic {
			automatic++
		}
	}
	if automatic != 2 || !ids[manual.ID] || ids[made[0].ID] || !ids[made[1].ID] || !ids[made[2].ID] {
		t.Fatalf("points %+v", points)
	}
	if _, err := s.CreateAutomatic(ctx, 0); err == nil {
		t.Error("kept no automatic point")
	}
}
