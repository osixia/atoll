package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletdomain"
)

// unboundFixture is an islet of alice whose creation stopped before its VM
// was bound, and the definition the agent made for it.
func unboundFixture(t *testing.T, dir string) (*envlist.List, envlist.Entry, string) {
	t.Helper()
	owners, err := envlist.Open(filepath.Join(dir, "environments.json"), []string{"debian"})
	if err != nil {
		t.Fatal(err)
	}
	entry, err := owners.Add(envlist.Identity{Person: "alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := owners.BeginDefine(entry.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	entry = owners.Entries()[1]
	uid := isletUIDBase + entry.Index
	definition, err := (isletdomain.Domain{
		ID: entry.ID, UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", UID: uid, GID: uid, TAP: vpn.Tap(entry.Index), MAC: "52:54:00:10:20:30",
		Disk: filepath.Join(agentipc.IsletStorage, "alice", entry.ID, "disk.qcow2"), PrivateDisk: true,
		GuestAgent: agentipc.ManagedGuestAgentSocket(entry.ID), Files: agentipc.ManagedFilesSocket(entry.ID),
		TPMSocket: agentipc.ManagedTPMSocket(entry.ID), MemoryMiB: 1024, CPUs: 1, Screens: 1,
	}).Definition("linux")
	if err != nil {
		t.Fatal(err)
	}
	return owners, entry, definition
}

// The domain left by a creation stopped is recognised only as the agent
// defined it for this islet of this person.
func TestUnboundDefinition(t *testing.T) {
	_, entry, definition := unboundFixture(t, t.TempDir())
	if err := unboundDefinition([]byte(definition), entry); err != nil {
		t.Fatal(err)
	}
	other := entry
	other.Person = "bob"
	if unboundDefinition([]byte(definition), other) == nil {
		t.Fatal("the domain of alice taken for one of bob")
	}
	other = entry
	other.ID = "islet-zzzzzzzz"
	if unboundDefinition([]byte(definition), other) == nil {
		t.Fatal("the domain taken for another islet")
	}
	other = entry
	other.Index++
	if unboundDefinition([]byte(definition), other) == nil {
		t.Fatal("the domain taken for another index")
	}
	uid := isletUIDBase + entry.Index
	for _, invalid := range []string{
		strings.ReplaceAll(definition, "+"+strconv.Itoa(uid)+":+"+strconv.Itoa(uid), "+"+strconv.Itoa(uid+1)+":+"+strconv.Itoa(uid+1)),
		strings.ReplaceAll(definition, "/alice/", "/bob/"),
	} {
		if invalid == definition {
			t.Fatal("fixture not changed")
		}
		if unboundDefinition([]byte(invalid), entry) == nil {
			t.Fatalf("accepted: %s", invalid)
		}
	}
}

// The domain is looked for by its name, never taken when it is bound to
// another islet or registered under another UUID; none, nothing to undefine.
func TestUnboundDomain(t *testing.T) {
	dir := t.TempDir()
	owners, entry, definition := unboundFixture(t, dir)
	t.Setenv("PATH", dir)
	t.Setenv("NAME", agentipc.EnvironmentDomain(entry.ID))
	t.Setenv("XML", filepath.Join(dir, "domain.xml"))
	if err := os.WriteFile(filepath.Join(dir, "domain.xml"), []byte(definition), 0600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/bash
case "$4" in
list) [ -n "$LISTED" ] && echo "$NAME"; echo osixia-atoll-debian ;;
domuuid) [ "$5" = "$NAME" ] && echo aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee ;;
dumpxml) [ "$5" = aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee ] && echo "$(<"$XML")" ;;
*) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	m := &managedIslets{owners: owners}
	ctx := context.Background()
	if uuid, err := m.unboundDomain(ctx, entry, nil); err != nil || uuid != "" {
		t.Fatalf("absent: %q, %v", uuid, err)
	}
	t.Setenv("LISTED", "1")
	if uuid, err := m.unboundDomain(ctx, entry, nil); err != nil || uuid != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" {
		t.Fatalf("present: %q, %v", uuid, err)
	}
	if _, err := m.unboundDomain(ctx, entry, &managedIslet{uuid: "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff", owner: "alice"}); err == nil {
		t.Fatal("taken under another registration")
	}
	bob := entry
	bob.Person = "bob"
	if _, err := m.unboundDomain(ctx, bob, nil); err == nil {
		t.Fatal("taken for another person")
	}
	other, err := owners.Add(envlist.Identity{Person: "alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := owners.BindDomain(other.ID, "alice", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", 64001); err != nil {
		t.Fatal(err)
	}
	if _, err := m.unboundDomain(ctx, entry, nil); err == nil {
		t.Fatal("taken although bound to another islet")
	}
}

// A removal goes to the managed islet when its VM is bound or its creation
// began (Defining), before anything else of it is forgotten; a failure keeps
// it whole.
func TestRemoveDefiningIsletRemovesItsVMFirst(t *testing.T) {
	s, _, _ := testIslets(t, true)
	ctx := context.Background()
	plain, err := s.add(ctx, testManifest, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defining, err := s.add(ctx, testManifest, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.trusted.BeginDefine(defining, "p1"); err != nil {
		t.Fatal(err)
	}
	var asked []string
	fail := true
	s.removeManaged = func(_ context.Context, e envlist.Entry) error {
		asked = append(asked, e.ID)
		if fail {
			return errors.New("libvirt unavailable")
		}
		return nil
	}
	if err := s.remove(ctx, plain); err != nil || len(asked) != 0 {
		t.Fatalf("an islet never defined: %v, %v", asked, err)
	}
	if err := s.remove(ctx, defining); err == nil {
		t.Fatal("removed although its domain may stay")
	}
	if _, ok := s.trusted.Index(defining); !ok || !s.files.envs.contains(defining) {
		t.Fatal("forgotten although its domain may stay")
	}
	fail = false
	if err := s.remove(ctx, defining); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.trusted.Index(defining); ok || len(asked) != 2 || asked[1] != defining {
		t.Fatalf("not removed: %v", asked)
	}
}
