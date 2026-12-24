package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletdomain"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
)

func TestManagedBackupPermission(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	// Stop allowed operations at the first libvirt check.
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte("#!/bin/bash\necho checked >&2\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	owners, err := envlist.Open(filepath.Join(dir, "list.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := owners.Add(envlist.Identity{Person: "p1", Publisher: "osixia", Islet: "bureau", Version: "1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := &managedIslet{uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", owner: e.Person}
	if err := owners.BindDomain(e.ID, d.owner, d.uuid, 64001); err != nil {
		t.Fatal(err)
	}
	domains := &managedIslets{domains: map[string]*managedIslet{e.ID: d}}
	call := withManagedIslets(nil, domains, owners, func() string { return d.owner }, func() bool { return true },
		nil, managedUSBAccess{}, func() policy.Policy { return policy.Policy{} }, nil)
	check := func(action agentv1.Action, count uint32, allowed bool) {
		t.Helper()
		r := &agentv1.Request{Environment: e.ID, Action: action, ManagedBackupCount: count}
		if got := managedBackupAllowed(owners, d, r); got != allowed {
			t.Fatalf("%s (%d): permission %t", action, count, got)
		}
		want := backupDenied
		if allowed {
			want = "Impossible de vérifier l’identité de cet îlot."
		}
		if got := call(context.Background(), r).Error; got != want {
			t.Fatalf("%s (%d): got %q, want %q", action, count, got, want)
		}
	}
	changes := func(allowed bool) {
		t.Helper()
		if got := managedBackupPermission(owners, d, e.ID); got != allowed {
			t.Fatalf("preflight permission = %t, want %t", got, allowed)
		}
		check(agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE, 0, allowed)
		check(agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE, 3, allowed)
		check(agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE, 0, allowed)
	}
	changes(false)
	if !d.tried.IsZero() {
		t.Fatal("denied backup triggered domain preparation")
	}
	d.ready.Store(true)
	changes(false)
	check(agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_LIST, 0, true)
	check(agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_DELETE, 0, true)
	if err := owners.Updated(e.ID, "2", true, false, isletfile.Limits{}, "", ""); err != nil {
		t.Fatal(err)
	}
	changes(false)
	if !owners.Entries()[0].Fresh {
		t.Fatal("denied restore changed the disk state")
	}
	if err := owners.Updated(e.ID, "3", false, true, isletfile.Limits{}, "", ""); err != nil {
		t.Fatal(err)
	}
	changes(true)
	if owners.Entries()[0].Fresh {
		t.Fatal("authorized restoration did not protect the disk before worker failure")
	}
}

func TestTransientDiskStartsWithoutEnablingBackups(t *testing.T) {
	d := isletdomain.Domain{
		ID: "islet-00000001", UID: 64001, GID: 64001, PrivateDisk: true, Transient: true,
		Disk:      agentipc.IsletStorage + "/0123456789abcdef/islet-00000001/disk.qcow2",
		NVRAM:     agentipc.IsletStorage + "/0123456789abcdef/islet-00000001/uefi-vars.fd",
		TPMSocket: agentipc.ManagedTPMSocket("islet-00000001"),
		MemoryMiB: 1024, CPUs: 1, Screens: 1,
	}
	raw, err := d.Definition("linux")
	if err != nil {
		t.Fatal(err)
	}
	if backupDiskUse("recover") != diskForStart {
		t.Fatal("cold start recovery must check the stopped disk")
	}
	b, err := managedDiskDefinition([]byte(raw), d.ID, d.UUID, uint32(d.UID), diskForStart)
	if err != nil || b.Disk != d.Disk || b.Gid != uint32(d.GID) || b.Action != "recover-transient" {
		t.Fatalf("cold start: %v, %v", b, err)
	}
	persistent := strings.Replace(raw, "<transient/>", "", 1)
	if normal, err := managedDiskDefinition([]byte(persistent), d.ID, d.UUID, uint32(d.UID), diskForStart); err != nil || normal.Action == "recover-transient" {
		t.Fatal("persistent islet would lose firmware on start", err)
	}
	for _, action := range []string{"list", "save", "restore", "delete", "unknown"} {
		use := backupDiskUse(action)
		if _, err := managedDiskDefinition([]byte(raw), d.ID, d.UUID, uint32(d.UID), use); err == nil {
			t.Errorf("transient disk accepted for %s", action)
		}
		if _, err := managedDiskDefinition([]byte(persistent), d.ID, d.UUID, uint32(d.UID), use); err != nil {
			t.Errorf("persistent disk refused for %s: %v", action, err)
		}
	}
	for _, invalid := range []string{
		strings.Replace(raw, "<transient/>", "<transient/><readonly/>", 1),
		strings.Replace(raw, "<transient/>", "<transient/><transient/>", 1),
		strings.Replace(raw, d.Disk, "relative.qcow2", 1),
		strings.Replace(raw, d.NVRAM, "", 1),
		strings.Replace(raw, "+64001:", "+64002:", 1),
	} {
		if _, err := managedDiskDefinition([]byte(invalid), d.ID, d.UUID, uint32(d.UID), diskForStart); err == nil {
			t.Error("unsafe transient disk accepted for start")
		}
	}
}
