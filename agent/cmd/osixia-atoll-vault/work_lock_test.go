package main

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/agent/internal/vaultwork"
)

func TestWorkPersons(t *testing.T) {
	disk := func(person string) *vaultv1.ManagedBackup {
		return &vaultv1.ManagedBackup{Disk: "/run/osixia-atoll/islet-storage/" + person + "/islet-00000001/disk.qcow2"}
	}
	for _, c := range []struct {
		r    *vaultv1.Request
		want []string
	}{
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_BACKUP, ManagedBackup: disk("p1")}, []string{"p1"}},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_FIRMWARE_COPY, ManagedBackup: disk("p1"), ManagedTarget: disk("p2")}, []string{"p1", "p2"}},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_RESTORE, Person: "p1", ManagedBackup: disk("p1")}, []string{"p1", "p1"}},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_PUBLISH_PERSON_REFERENCES, Person: "p1"}, []string{"p1"}},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_PUBLISH_ISLET_STORAGE, Person: "p1"}, []string{"p1"}},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_UNPUBLISH_ISLET_STORAGE, Person: "p1"}, []string{"p1"}},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_REMOVE_ISLET_STORAGE, Person: "p1"}, []string{"p1"}},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_PUBLISH_PERSON_REFERENCES, Person: "p1"}, []string{"p1"}},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_INSPECT_IMAGE, Person: "p1"}, []string{"p1"}},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_INSPECT_IMAGE}, nil},
		// The vault itself: never held back by the lock of the computer.
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_VERIFY, Person: "p1"}, nil},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_OPEN, Person: "p1"}, nil},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CLOSE, Person: "p1"}, nil},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_RECOVER, Person: "p1"}, nil},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CHANGE, Person: "p1"}, nil},
		{&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_STATE, Person: "p1"}, nil},
	} {
		got, err := workPersons(c.r)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, %v; want %q", c.r.Operation, got, err, c.want)
		}
	}
	for _, d := range []string{"/tmp/disk.qcow2", "/run/osixia-atoll/islet-storage/../x/islet-00000001/disk.qcow2", "/run/osixia-atoll/islet-storage/p1/disk.qcow2"} {
		if _, err := workPersons(&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_BACKUP, ManagedBackup: &vaultv1.ManagedBackup{Disk: d}}); err == nil {
			t.Errorf("%s: a person read from a disk out of the islet storage", d)
		}
	}
}

func TestWorkRefusedWhileTheComputerIsLocked(t *testing.T) {
	workDir = t.TempDir()
	t.Cleanup(func() { workDir = vaultwork.Dir })
	backup := &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_BACKUP,
		ManagedBackup: &vaultv1.ManagedBackup{Disk: "/run/osixia-atoll/islet-storage/p1/islet-00000001/disk.qcow2"}}
	shares, refused, err := holdWork(backup)
	if err != nil || refused != nil {
		t.Fatalf("work refused while unlocked: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	if _, err := vaultwork.Exclusive(ctx, workDir, "p1"); err == nil {
		t.Fatal("exclusive taken while a request works")
	}
	cancel()
	shares.Close()
	held, err := vaultwork.Exclusive(context.Background(), workDir, "p1")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	_, refused, err = holdWork(backup)
	if !errors.Is(err, vaultwork.ErrLocked) || refused.GetOutcome() != vaultv1.Outcome_OUTCOME_BUSY || refused.GetBackupError() == "" {
		t.Fatalf("backup while locked: %v, %v", refused, err)
	}
	publish := &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_PUBLISH_PERSON_REFERENCES, Person: "p1"}
	if _, refused, err = holdWork(publish); refused.GetOutcome() != vaultv1.Outcome_OUTCOME_BUSY || refused.GetBackupError() != "" {
		t.Fatalf("publish while locked: %v, %v", refused, err)
	}
	// The code of unlocking is still checked, another person still served.
	if _, refused, err = holdWork(&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_VERIFY, Person: "p1"}); refused != nil || err != nil {
		t.Fatalf("verify while locked: %v, %v", refused, err)
	}
	other, refused, err := holdWork(&vaultv1.Request{Operation: vaultv1.Operation_OPERATION_PUBLISH_PERSON_REFERENCES, Person: "p2"})
	if refused != nil || err != nil {
		t.Fatalf("another person refused: %v", err)
	}
	other.Close()
}
