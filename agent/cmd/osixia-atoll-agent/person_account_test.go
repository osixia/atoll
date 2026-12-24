package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

// On our ISO, each person has an account number of the range of Atoll,
// kept, never given twice, even after a removal; a file that breaks these
// rules is refused.
func TestPersonAccounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persons.json")
	p, err := openPersons(path)
	if err != nil {
		t.Fatal(err)
	}
	first := p.Current()
	if p.Account(first) != 0 {
		t.Fatal("an account without our ISO")
	}
	published := map[string]int{}
	publish := func(id string, uid int) { published[id] = uid }
	if err := p.GiveAccounts(publish); err != nil {
		t.Fatal(err)
	}
	if p.Account(first) != personUIDFirst || published[first] != personUIDFirst {
		t.Fatalf("first account %d, published %v", p.Account(first), published)
	}
	second, err := p.Add("Camille")
	if err != nil {
		t.Fatal(err)
	}
	if p.Account(second) != personUIDFirst+1 || published[second] != personUIDFirst+1 {
		t.Fatalf("second account %d", p.Account(second))
	}
	if err := p.markRemoved(second); err != nil {
		t.Fatal(err)
	}
	if p.removedAccount(second) != personUIDFirst+1 {
		t.Fatal("account of the removed person forgotten before its cleaning")
	}
	if err := p.completeRemoval(second); err != nil || p.removedAccount(second) != 0 {
		t.Fatal("account of the removed person kept after its cleaning", err)
	}
	third, err := p.Add("Dominique")
	if err != nil {
		t.Fatal(err)
	}
	if p.Account(third) != personUIDFirst+2 {
		t.Fatalf("number given again: %d", p.Account(third))
	}
	again, err := openPersons(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.GiveAccounts(publish); err != nil || again.Account(first) != personUIDFirst || again.Account(third) != personUIDFirst+2 {
		t.Fatalf("accounts not kept: %v", err)
	}
	if name, ok := personAccountName(first); !ok || name != "osixia-atoll-"+first {
		t.Fatalf("name %q", name)
	}
	for _, bad := range []string{
		`{"version":1,"people":[{"id":"a","uid":30000}]}`,
		`{"version":1,"people":[{"id":"a","uid":29999}],"nextUID":30000}`,
		`{"version":1,"people":[{"id":"a","uid":30000},{"id":"b","uid":30000}],"nextUID":30001}`,
		`{"version":1,"people":[{"id":"a"}],"nextUID":40001}`,
		`{"version":1,"people":[{"id":"a"}],"nextUID":30002,"removedAccounts":{"b":30001}}`,
	} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := openPersons(path); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

// Past the range, no other account is given.
func TestPersonAccountsFull(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persons.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"people":[{"id":"a","uid":39999}],"nextUID":40000}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := openPersons(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.GiveAccounts(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Add("Camille"); err != errNoAccountLeft {
		t.Fatalf("added past the range: %v", err)
	}
}

// Every identifier a person may have makes a name of account Linux takes.
func TestPersonAccountNameFits(t *testing.T) {
	name, ok := personAccountName(strings.Repeat("a", policy.MaxPersonID))
	if !ok || len(name) != 31 {
		t.Fatalf("%q, %d characters", name, len(name))
	}
	if _, ok := personAccountName(strings.Repeat("a", policy.MaxPersonID+1)); ok {
		t.Fatal("name too long")
	}
}

// The key of a person in an export is not an identifier here: one longer
// is kept and read again at the next start.
func TestImportKeyLongerThanAnIdentifier(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persons.json")
	p, err := openPersons(path)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	err = p.insert(&personEntry{ID: "anne", Name: "Anne", ImportID: strings.Repeat("0", 32) + ":" + strings.Repeat("a", 32)})
	p.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openPersons(path); err != nil {
		t.Fatalf("the next start: %v", err)
	}
}
