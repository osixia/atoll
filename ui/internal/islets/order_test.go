package islets

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The islets are listed in the order they were added, their identifiers
// being drawn at random; those made before AddedUnixNano first.
func TestRecordsInOrderOfAddition(t *testing.T) {
	records := []Record{
		{ID: "islet-aaaaaaaa", AddedUnixNano: 30},
		{ID: "islet-zzzzzzzz", AddedUnixNano: 10},
		{ID: "islet-mmmmmmmm"},
		{ID: "islet-bbbbbbbb", AddedUnixNano: 20},
		{ID: "islet-cccccccc"},
	}
	sortRecords(records)
	var ids []string
	for _, r := range records {
		ids = append(ids, r.ID)
	}
	if want := []string{"islet-cccccccc", "islet-mmmmmmmm", "islet-zzzzzzzz", "islet-bbbbbbbb", "islet-aaaaaaaa"}; !slices.Equal(ids, want) {
		t.Fatalf("%v, want %v", ids, want)
	}
}

// Only the directories of an identifier of the agent are islets, removals
// in progress included; an islet-N of before is not one.
func TestIdsOfTheAgent(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"islet-a1b2c3d4", removing + "islet-e5f6g7h8", "islet-1", "islet-12345", "other"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s := &Store{Dir: dir, Reserve: func(context.Context, []byte, []byte, string) (string, error) { return "", nil }}
	ids := s.ids()
	slices.Sort(ids)
	if want := []string{"islet-a1b2c3d4", "islet-e5f6g7h8"}; !slices.Equal(ids, want) {
		t.Fatalf("%v, want %v", ids, want)
	}
}
