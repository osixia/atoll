package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/policystore"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// protectedPeople starts the agent on the people of dir.
func protectedPeople(t *testing.T, dir string, c *fakeCounter) (*admin.Admin, *persons, error) {
	t.Helper()
	a, err := admin.OpenCounted(filepath.Join(dir, "admin.json"), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := openPersons(filepath.Join(dir, "persons.json"))
	if err != nil {
		t.Fatal(err)
	}
	return a, p, p.Protect(a)
}

// A person removed does not come back with an older registry: the vaults and
// the administration stay closed. A cut before the counter goes up closes
// nothing.
func TestRemovedPersonAnchored(t *testing.T) {
	dir, c := t.TempDir(), &fakeCounter{}
	a, p, err := protectedPeople(t, dir, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.GiveAccounts(func(string, int) {}); err != nil {
		t.Fatal(err)
	}
	id, err := p.Add("Bob")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "persons.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	counted := c.value
	// A name is not of the security state: nothing to count.
	if err := p.Rename(id, "Robert"); err != nil || c.value != counted {
		t.Fatal("name counted", err)
	}

	// The TPM does not answer: she is removed all the same, the computer
	// closed until its next start.
	c.fail = os.ErrDeadlineExceeded
	p.setCurrent(p.f.People[0].ID)
	if err := p.markRemoved(id); err != nil || !p.WasRemoved(id) {
		t.Fatal(err)
	}
	if a.CheckGeneration() == nil {
		t.Fatal("open after a write not counted")
	}
	c.fail = nil
	if a, p, err = protectedPeople(t, dir, c); err != nil || a.CheckGeneration() != nil || !p.WasRemoved(id) {
		t.Fatal("closed after a cut", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, before, 0o600); err != nil {
		t.Fatal(err)
	}
	a, _, err = protectedPeople(t, dir, c)
	if !errors.Is(err, admin.ErrOlder) || a.Allowed() {
		t.Fatalf("person removed back: %v", err)
	}
	v, _, calls := testVaults(t)
	v.admin = a
	if err := v.do(t.Context(), vaultv1.Operation_OPERATION_OPEN, "right secret"); err != admin.ErrUnavailable || *calls != 0 {
		t.Fatalf("vault opened: %v", err)
	}
	// The file of now put back, nothing was lost.
	if err := os.WriteFile(path, after, 0o600); err != nil {
		t.Fatal(err)
	}
	if a, _, err = protectedPeople(t, dir, c); err != nil || a.CheckGeneration() != nil {
		t.Fatal(err)
	}
}

// Neither a return to the version before, which puts back older documents,
// nor its failure, which puts back the later ones, closes the computer.
func TestStateReturnAnchored(t *testing.T) {
	dir, c := updated(t), &fakeCounter{}
	// What a real computer kept of these versions.
	putState(t, dir, "persons.json", marshal(t, people(map[string]bool{paulID: true}, personUIDFirst+3, &personEntry{ID: lucieID, UID: personUIDFirst})))
	start := func(trial bool) (*admin.Admin, *policystore.Store) {
		t.Helper()
		a, err := admin.OpenCounted(filepath.Join(dir, "admin.json"), c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if trial || stateAside(dir) {
			a.HoldFloors()
		}
		store, err := policystore.Open(filepath.Join(dir, "policy"))
		if err != nil {
			t.Fatal(err)
		}
		p, err := openPersonsWith(filepath.Join(dir, "persons.json"), filepath.Join(t.TempDir(), "ticket"), bootID, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(store.Protect(a), p.Protect(a)); err != nil || a.CheckGeneration() != nil {
			t.Fatalf("closed: %v", err)
		}
		return a, store
	}
	_, store := start(false)
	installPersonMDM(t, store, lucieID)
	if err := returnOf(dir, "3.0", true).prepare(); err != nil {
		t.Fatal(err)
	}
	// Version 3.0 receives a document 2.0 does not read, and counts it.
	file := "policy/mdm/people/" + lucieID + ".json"
	var envelope map[string][]byte
	if err := json.Unmarshal([]byte(stateOf(t, dir, file)), &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["payload"] = bytes.Replace(bytes.Replace(envelope["payload"], []byte(`"revision":1`), []byte(`"revision":4`), 1), []byte(`"document":{`), []byte(`"document":{"later":1,`), 1)
	putState(t, dir, file, marshal(t, envelope))
	a, err := admin.OpenCounted(filepath.Join(dir, "admin.json"), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.Raise("policies", map[string]uint64{"mdm/person/" + lucieID: 4})

	if err := returnOf(dir, "2.0", true).prepare(); err != nil {
		t.Fatal(err)
	}
	counted := c.value
	if _, store = start(true); store.MDMRevision(policy.MDMPerson, lucieID) != 1 {
		t.Fatal("document not taken back")
	}
	if c.value != counted {
		t.Fatal("floors raised on trial")
	}
	// Confirmed.
	if err := returnOf(dir, "2.0", false).prepare(); err != nil {
		t.Fatal(err)
	}
	if stateAside(dir) {
		t.Fatal("files still put aside")
	}
	start(false)
}

// peopleCounter copies the disk around each count, where the power may go.
type peopleCounter struct {
	fakeCounter
	t    *testing.T
	dir  string
	cuts []peopleCut
}

type peopleCut struct {
	files map[string]string
	value uint64
}

func (c *peopleCounter) cut() {
	c.t.Helper()
	d := peopleCut{map[string]string{}, c.value}
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		c.t.Fatal(err)
	}
	for _, e := range entries {
		d.files[e.Name()] = stateOf(c.t, c.dir, e.Name())
	}
	c.cuts = append(c.cuts, d)
}

func (c *peopleCounter) Increment() (uint64, error) {
	c.cut()
	defer c.cut()
	return c.fakeCounter.Increment()
}

// Whatever the moment of a cut while a person is removed or takes an
// account, the computer opens at its next start.
func TestPeopleAnchoredCut(t *testing.T) {
	dir := t.TempDir()
	c := &peopleCounter{t: t, dir: dir}
	a, err := admin.OpenCounted(filepath.Join(dir, "admin.json"), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := openPersons(filepath.Join(dir, "persons.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Protect(a); err != nil {
		t.Fatal(err)
	}
	c.cuts = nil
	if err := p.GiveAccounts(func(string, int) {}); err != nil {
		t.Fatal(err)
	}
	id, err := p.Add("Bob")
	if err != nil {
		t.Fatal(err)
	}
	p.setCurrent(p.f.People[0].ID)
	if err := p.markRemoved(id); err != nil {
		t.Fatal(err)
	}
	if err := p.completeRemoval(id); err != nil {
		t.Fatal(err)
	}
	c.cut()
	if len(c.cuts) != 7 {
		t.Fatalf("%d moments, three changes counted", len(c.cuts))
	}
	for i, d := range c.cuts {
		again := t.TempDir()
		for name, data := range d.files {
			putState(t, again, name, []byte(data))
		}
		if a, _, err := protectedPeople(t, again, &fakeCounter{value: d.value}); err != nil || a.CheckGeneration() != nil {
			t.Fatalf("cut %d: %v", i, err)
		}
		// The registry of any of them, with the administrator file of now.
		if d.files["persons.json"] == c.cuts[6].files["persons.json"] || i >= 4 {
			continue
		}
		putState(t, again, "admin.json", []byte(c.cuts[6].files["admin.json"]))
		_ = os.Remove(filepath.Join(again, "admin.json.next"))
		if _, _, err := protectedPeople(t, again, &fakeCounter{value: c.value}); !errors.Is(err, admin.ErrOlder) {
			t.Fatalf("cut %d: older registry: %v", i, err)
		}
	}
}
