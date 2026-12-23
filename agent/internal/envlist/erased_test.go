package envlist

import (
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// What the MDM is still to be told survives a restart and what the person
// saw, the last time for each alone, bounded; one erased since those given
// stays, and a person removed takes hers.
func TestErased(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list")
	l, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	erase := func(instance string, at int64) string {
		t.Helper()
		e, err := l.Add(Identity{Person: "p1", Publisher: "osixia", Islet: "debian", Instance: instance, Version: "13", Imposed: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Lift("p1", ByOrganization, []string{e.ID}, nil); err != nil {
			t.Fatal(err)
		}
		if err := l.RemoveWithdrawn(e.ID, true, time.Unix(at, 0)); err != nil {
			t.Fatal(err)
		}
		return e.ID
	}
	id := erase("travail", 10)
	if err := l.WithdrawnSeen(id, "p1"); err != nil {
		t.Fatal(err)
	}
	given := l.Erased()
	erase("travail", 20)
	if l, err = Open(path, nil); err != nil {
		t.Fatal(err)
	}
	if err := l.ErasedGiven(given); err != nil {
		t.Fatal(err)
	}
	if got := l.Erased(); len(got) != 1 || got[0].ErasedUnix != 20 || !got[0].Forbidden {
		t.Fatalf("erased %+v", got)
	}
	for i := range maxWithdrawn {
		erase("i"+strconv.Itoa(i), 30)
	}
	if got := l.Erased(); len(got) != maxWithdrawn || got[0].Instance != "i0" {
		t.Fatalf("%d kept, first %+v", len(got), got[0])
	}
	if err := l.ForgetWithdrawn("p1"); err != nil || len(l.Erased()) != 0 {
		t.Fatalf("%v, %v", err, l.Erased())
	}
}
