package islets

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// An islet takes a name of its own, kept in its record; a name another
// islet or environment bears, or that does not hold, is refused and changes
// nothing.
func TestRename(t *testing.T) {
	s, _ := newStore(t)
	s.NameTaken = func(name string) bool { return strings.EqualFold(name, "Windows") }
	ctx := context.Background()
	data := file(t, testManifest(), testDisk, nil)
	first, err := s.Import(ctx, bytes.NewReader(data), nothing)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Import(ctx, bytes.NewReader(data), nothing)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rename(second.ID, "Debian perso"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]error{
		"debian PERSO":          ErrNameTaken,
		"windows":               ErrNameTaken,
		"":                      ErrName,
		" Travail":              ErrName,
		"deux\nlignes":          ErrName,
		"invisible​":            ErrName,
		strings.Repeat("a", 33): ErrName,
	} {
		if _, err := s.Rename(first.ID, name); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", name, err, want)
		}
	}
	if _, err := s.Rename("islet-9", "Ailleurs"); !errors.Is(err, ErrUnknown) {
		t.Errorf("unknown: %v", err)
	}
	// Its own name in other letters is no other islet's.
	if _, err := s.Rename(second.ID, "DEBIAN PERSO"); err != nil {
		t.Fatal(err)
	}
	r, err := readRecord(filepath.Join(s.Dir, second.ID, recordFile), second.ID)
	if err != nil || r.Name != "DEBIAN PERSO" || r.Instance != second.Instance || r.Image != second.Image {
		t.Fatalf("record %+v, %v", r, err)
	}
	if got, _ := s.find(first.ID); got.Name != first.Name {
		t.Fatalf("first renamed: %+v", got)
	}
}
