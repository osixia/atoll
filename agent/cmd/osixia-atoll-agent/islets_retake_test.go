package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// newFailing is a computer whose policy imposes "travail", additions closed,
// where the creation of the VM fails while fail is set.
func newFailing(t *testing.T) (c *creation, fail *error, unmade *error) {
	c = newCreation(t)
	fail, unmade = new(error), new(error)
	c.islets.createManaged = func(_ context.Context, e envlist.Entry, reference string) error {
		if err := c.trusted.BeginDefine(e.ID, e.Person); err != nil {
			return err
		}
		if *fail != nil {
			return *fail
		}
		c.made = append(c.made, e.ID+" "+reference)
		return nil
	}
	c.islets.checkUnmade = func(context.Context, envlist.Entry) error { return *unmade }
	c.set(t, imposed(true, "travail"))
	return c, fail, unmade
}

func (c *creation) count() int {
	n := 0
	for _, e := range c.trusted.Entries() {
		if e.Islet {
			n++
		}
	}
	return n
}

// The creation of the VM fails: the islet still may not be removed, and a
// new try takes up the entry and makes it, once.
func TestImposedIsletTakenUpAfterAFailure(t *testing.T) {
	c, fail, _ := newFailing(t)
	signed := isletfile.Sign(testManifest, c.private)
	*fail = errors.New("libvirt unavailable")
	id, refused := c.ask(testManifest, signed, "travail")
	if refused != "" || c.create(id, zeros) {
		t.Fatalf("%q %v", refused, c.made)
	}
	if c.islets.remove(context.Background(), id) == nil {
		t.Fatal("an imposed islet removed")
	}
	before, _ := c.islets.entry(id)
	for range 2 {
		again, refused := c.ask(testManifest, signed, "travail")
		if refused != "" || again != id || c.count() != 1 {
			t.Fatalf("not taken up: %q, %q, %d islets", again, refused, c.count())
		}
		if after, _ := c.islets.entry(id); after != before {
			t.Fatalf("changed: %+v, before %+v", after, before)
		}
	}
	*fail = nil
	if !c.create(id, zeros) {
		t.Fatal("not made")
	}
	if err := c.trusted.BindDomain(id, "p1", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", 64001); err != nil {
		t.Fatal(err)
	}
	if _, refused := c.ask(testManifest, signed, "travail"); refused == "" {
		t.Fatal("an islet with its VM taken up")
	}
}

// Cut between the record and the creation, the list read again.
func TestImposedIsletTakenUpAfterACut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "environments.json")
	identity := envlist.Identity{Publisher: "osixia", Islet: "internet", Instance: "travail", Version: "1", Image: zeros, System: "linux", Architecture: "amd64", Person: "p1", Imposed: true, CatalogGenerated: 20}
	list, err := envlist.Open(path, []string{"debian"})
	if err != nil {
		t.Fatal(err)
	}
	e, err := list.Add(identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	if list, err = envlist.Open(path, []string{"debian"}); err != nil {
		t.Fatal(err)
	}
	identity.CatalogGenerated = 0
	again, err := list.Retake(e.ID, identity)
	if err != nil || again != e {
		t.Fatalf("%+v, %v, before %+v", again, err, e)
	}
	for name, change := range map[string]func(*envlist.Identity){
		"another person":   func(i *envlist.Identity) { i.Person = "p2" },
		"another instance": func(i *envlist.Identity) { i.Instance = "web" },
	} {
		other := identity
		change(&other)
		if _, err := list.Retake(e.ID, other); !errors.Is(err, envlist.ErrInstanceTaken) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Never one whose VM or disk may exist, withdrawn, no longer imposed, or
// that a person added.
func TestIsletNotTakenUp(t *testing.T) {
	c, _, unmade := newFailing(t)
	signed := isletfile.Sign(testManifest, c.private)
	id, _ := c.ask(testManifest, signed, "travail")
	*unmade = errors.New("its directory is not empty")
	if _, refused := c.ask(testManifest, signed, "travail"); refused != "Cet îlot est déjà sur cet ordinateur." {
		t.Fatalf("with a disk: %q", refused)
	}
	*unmade = nil
	proposed := imposed(false, "travail")
	proposed.Islets["travail"].Installed.Imposed = false
	c.islets.applied = func() policy.Policy { return proposed }
	c.unlock(t)
	if _, refused := c.ask(testManifest, signed, "travail"); refused == "" {
		t.Fatal("no longer imposed, taken up")
	}
	c.islets.applied = func() policy.Policy { return c.policies.Effective("p1") }
	c.set(t, imposed(true))
	if !c.trusted.Withdrawing(id) {
		t.Fatal("not being withdrawn")
	}
	c.islets.applied = func() policy.Policy { return imposed(true, "travail") }
	if _, refused := c.ask(testManifest, signed, "travail"); refused == "" {
		t.Fatal("taken up while being withdrawn")
	}
}

// The policy now names another image, or its catalog another version: the
// empty entry is replaced in place, the former image no longer made.
func TestUnmadeIsletReplaced(t *testing.T) {
	c, _, _ := newFailing(t)
	id, _ := c.ask(testManifest, isletfile.Sign(testManifest, c.private), "travail")
	before, _ := c.islets.entry(id)
	ones := strings.Repeat("1", 64)
	next := bytes.Replace(bytes.Replace(testManifest, []byte(zeros), []byte(ones), 1), []byte(`"version":"1"`), []byte(`"version":"2"`), 1)
	again, refused := c.ask(next, isletfile.Sign(next, c.private), "travail")
	after, _ := c.islets.entry(id)
	if refused != "" || again != id || c.count() != 1 || after.Image != ones || after.Version != "2" || after.Index != before.Index || !after.Imposed {
		t.Fatalf("%q %q %+v", again, refused, after)
	}
	if c.create(id, zeros) || !c.create(id, ones) {
		t.Fatalf("made: %v", c.made)
	}
}

// Nothing made means no registration, no domain by its name and no file of
// its own; what cannot be read counts as made.
func TestCheckUnmade(t *testing.T) {
	dir, space := t.TempDir(), t.TempDir()
	_, entry, _ := unboundFixture(t, dir)
	t.Setenv("PATH", dir)
	t.Setenv("NAME", agentipc.EnvironmentDomain(entry.ID))
	script := "#!/bin/bash\n[ -n \"$FAIL\" ] && exit 1\n[ -n \"$LISTED\" ] && echo \"$NAME\"\necho osixia-atoll-debian\n"
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	m := &managedIslets{privateSpace: func(string) (string, error) { return space, nil }}
	ctx := context.Background()
	check := func(name string, want bool) {
		t.Helper()
		if err := m.checkUnmade(ctx, entry); (err == nil) != want {
			t.Fatalf("%s: %v", name, err)
		}
	}
	check("nothing", true)
	t.Setenv("FAIL", "1")
	check("libvirt unavailable", false)
	t.Setenv("FAIL", "")
	t.Setenv("LISTED", "1")
	check("its domain", false)
	t.Setenv("LISTED", "")
	files := filepath.Join(space, "islets", entry.ID)
	if err := os.MkdirAll(files, 0o700); err != nil {
		t.Fatal(err)
	}
	check("an empty directory", true)
	if err := os.WriteFile(filepath.Join(files, ".overlay-1"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check("a disk only staged", true)
	if err := os.WriteFile(filepath.Join(files, "disk.qcow2"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check("its disk", false)
	if err := os.Remove(filepath.Join(files, "disk.qcow2")); err != nil {
		t.Fatal(err)
	}
	m.domains = map[string]*managedIslet{entry.ID: {owner: entry.Person}}
	check("its registration", false)
	m.domains = nil
	m.privateSpace = func(string) (string, error) { return "", errors.New("closed") }
	check("the space closed", false)
}
