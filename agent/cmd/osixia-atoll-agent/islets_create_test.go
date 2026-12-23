package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/envlist"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

// creation is a computer with an administrator code, its mode closed, asked
// through the local API as the interface does.
type creation struct {
	*withdrawnComputer
	call func(context.Context, *agentv1.Request) *agentv1.Response
	mode *admin.Admin
	made []string
}

const creationCode = "une phrase assez longue"

func newCreation(t *testing.T) *creation {
	t.Helper()
	mode, err := admin.Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	c := &creation{withdrawnComputer: newWithdrawnComputer(t), mode: mode}
	c.islets.allowed = func() bool { return !c.islets.applied().IsletChangesRefused() && mode.Allowed() }
	c.islets.createManaged = func(_ context.Context, e envlist.Entry, reference string) error {
		c.made = append(c.made, e.ID+" "+reference)
		return nil
	}
	c.call = withAdmin(withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, c.islets), mode)
	if r := c.call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCode: creationCode}); r.Error != "" {
		t.Fatal(r.Error)
	}
	mode.Lock()
	return c
}

func (c *creation) ask(manifest, signature []byte, instance string) (string, string) {
	r := c.call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_ADD_ISLET, IsletManifest: manifest, IsletSignature: signature, IsletInstance: instance})
	return r.Islet, r.Error
}

func (c *creation) create(id, reference string) bool {
	before := len(c.made)
	r := c.call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_MANAGED_ISLET_CREATE, Environment: id, Id: reference})
	return r.Error == "" && len(c.made) == before+1 && c.made[before] == id+" "+reference
}

func (c *creation) unlock(t *testing.T) {
	t.Helper()
	if r := c.call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: creationCode}); r.Error != "" {
		t.Fatal(r.Error)
	}
}

var zeros = strings.Repeat("0", 64)

// The islet the policy imposes is added and its VM made, isletChanges
// imposed off or only the administrator mode closed; nothing else is.
func TestImposedIsletCreatedWhenChangesAreClosed(t *testing.T) {
	for _, closed := range []bool{true, false} {
		c := newCreation(t)
		signed := isletfile.Sign(testManifest, c.private)
		c.set(t, imposed(closed, "travail"))
		id, refused := c.ask(testManifest, signed, "travail")
		if refused != "" {
			t.Fatalf("closed %v: imposed islet not added: %s", closed, refused)
		}
		if c.create(id, strings.Repeat("1", 64)) {
			t.Fatal("made over another image than that of the policy")
		}
		if !c.create(id, zeros) {
			t.Fatalf("closed %v: imposed islet not made", closed)
		}
		other := bytes.Replace(testManifest, []byte(`"islet":"internet"`), []byte(`"islet":"debian"`), 1)
		for name, try := range map[string]func() (string, string){
			"of the person": func() (string, string) { return c.ask(testManifest, signed, "") },
			"not in policy": func() (string, string) { return c.ask(testManifest, signed, "perso") },
			"not verified":  func() (string, string) { return c.ask(testManifest, nil, "travail") },
			"another image": func() (string, string) { return c.ask(other, isletfile.Sign(other, c.private), "travail") },
		} {
			if id, refused := try(); refused == "" || id != "" {
				t.Errorf("closed %v: %s added", closed, name)
			}
		}
	}
}

// An islet of the person, added while the mode was open, is not made once
// it is closed; open, it may stand on an image she froze.
func TestIsletOfThePersonNotCreatedWhenClosed(t *testing.T) {
	c := newCreation(t)
	c.set(t, imposed(false, "travail"))
	c.unlock(t)
	id, refused := c.ask(testManifest, isletfile.Sign(testManifest, c.private), "")
	if refused != "" {
		t.Fatal(refused)
	}
	c.mode.Lock()
	if c.create(id, zeros) {
		t.Fatal("made with the mode closed")
	}
	c.unlock(t)
	if !c.create(id, strings.Repeat("1", 64)) {
		t.Fatal("not made with the mode open")
	}

	// One without publisher, which the policy sets under the name drawn.
	id, refused = c.ask(testManifest, nil, "")
	if refused != "" {
		t.Fatal(refused)
	}
	e, _ := c.islets.entry(id)
	p := imposed(false)
	c.islets.applied = func() policy.Policy { return p }
	p.Islets[e.Instance] = policy.Islet{Name: &policy.Setting[string]{Value: "Bureau"}}
	if !c.create(id, zeros) {
		t.Fatal("an islet the policy only sets not made")
	}
	p.Islets[e.Instance] = policy.Islet{Installed: &policy.Setting[bool]{Value: false, Imposed: true}}
	if c.create(id, zeros) {
		t.Fatal("an islet the policy refuses made")
	}
}

// The policy is read again when the VM is made: no longer imposed, imposed
// from another image, refused, or being withdrawn, the islet is not made.
func TestCreationReadsThePolicyAgain(t *testing.T) {
	another := imposed(true, "travail")
	another.Islets["travail"] = policy.Islet{Image: "osixia/debian", Installed: &policy.Setting[bool]{Value: true, Imposed: true}}
	refusedNow := imposed(true, "travail")
	refusedNow.Islets["travail"] = policy.Islet{Image: "osixia/internet", Installed: &policy.Setting[bool]{Value: false, Imposed: true}}
	for name, next := range map[string]policy.Policy{"lifted": imposed(true), "another image": another, "refused": refusedNow} {
		c := newCreation(t)
		c.set(t, imposed(true, "travail"))
		id, refused := c.ask(testManifest, isletfile.Sign(testManifest, c.private), "travail")
		if refused != "" {
			t.Fatal(refused)
		}
		// The policy alone, without what a lifted presence records.
		c.islets.applied = func() policy.Policy { return next }
		if c.create(id, zeros) {
			t.Errorf("%s: made", name)
		}
		c.islets.applied = func() policy.Policy { return imposed(true, "travail") }
		if !c.create(id, zeros) {
			t.Errorf("%s: not made once imposed again", name)
		}
	}

	c := newCreation(t)
	c.set(t, imposed(true, "travail"))
	id, _ := c.ask(testManifest, isletfile.Sign(testManifest, c.private), "travail")
	c.set(t, imposed(true))
	if !c.trusted.Withdrawing(id) {
		t.Fatal("not being withdrawn")
	}
	c.islets.applied = func() policy.Policy { return imposed(true, "travail") }
	if c.create(id, zeros) {
		t.Fatal("made while being withdrawn")
	}
}

// An islet without publisher of an import is made with the mode closed from
// its very image kept here, not once additions are refused or the image no
// longer the one the policy names.
func TestUnverifiedInitialIsletCreated(t *testing.T) {
	c := newCreation(t)
	c.islets.images = t.TempDir()
	dir := filepath.Join(c.islets.images, zeros)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), testManifest, 0o644); err != nil {
		t.Fatal(err)
	}
	of := func(print string, closed bool) policy.Policy {
		p := imposed(closed)
		p.Islets["bureau"] = policy.Islet{InitialImage: print}
		return p
	}
	now := of(zeros, false)
	c.islets.applied = func() policy.Policy { return now }
	other := slices.Concat(testManifest, []byte("\n"))
	if _, refused := c.ask(other, nil, "bureau"); refused == "" {
		t.Fatal("another manifest added")
	}
	id, refused := c.ask(testManifest, nil, "bureau")
	if refused != "" {
		t.Fatal(refused)
	}
	for name, p := range map[string]policy.Policy{"closed": of(zeros, true), "another image": of(strings.Repeat("1", 64), false)} {
		if now = p; c.create(id, zeros) {
			t.Errorf("%s: made", name)
		}
	}
	now = of(zeros, false)
	c.islets.verifiedOnly = func() bool { return true }
	if c.create(id, zeros) {
		t.Error("made on a computer of verified islets only")
	}
	c.islets.verifiedOnly = nil
	if !c.create(id, zeros) {
		t.Fatal("not made")
	}
}
