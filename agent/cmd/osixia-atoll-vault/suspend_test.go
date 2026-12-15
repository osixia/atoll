package main

import (
	"context"
	"testing"

	"github.com/osixia/atoll/agent/internal/vault"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/agent/internal/vaultwork"
)

// The suspension is done only while osixia-atoll-agent holds the work lock of the
// space, the proof that no work of the service runs on it any more.
func TestSuspendNeedsTheWorkLock(t *testing.T) {
	workDir = t.TempDir()
	t.Cleanup(func() { workDir = vaultwork.Dir })
	vaults := &vault.Vaults{Suspended: func(string) (bool, error) { return false, nil }}
	suspend := &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_SUSPEND, Person: "p1"}
	refused, err := refuseSuspended(vaults, suspend)
	if refused == nil || refused.Outcome != vaultv1.Outcome_OUTCOME_FAILED || err == nil {
		t.Fatalf("suspension without the lock: %v %v", refused, err)
	}
	// The check let the lock go: osixia-atoll-agent takes it.
	held, err := vaultwork.Exclusive(context.Background(), workDir, "p1")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if refused, err := refuseSuspended(vaults, suspend); refused != nil {
		t.Fatalf("suspension with the lock: %v %v", refused, err)
	}
	// The lock of another person proves nothing for this one.
	if refused, _ := refuseSuspended(vaults, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_SUSPEND, Person: "p2"}); refused == nil {
		t.Fatal("suspension under the lock of another person")
	}
}

// A suspended vault receives no work that would wait on its device: the
// workers of the service included, whose space is read from their disk.
func TestWorkRefusedOnASuspendedVault(t *testing.T) {
	workDir = t.TempDir()
	t.Cleanup(func() { workDir = vaultwork.Dir })
	vaults := &vault.Vaults{Suspended: func(name string) (bool, error) { return name == "osixia-atoll-vault-p1", nil }}
	backup := &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_BACKUP,
		ManagedBackup: &vaultv1.ManagedBackup{Disk: "/run/osixia-atoll/islet-storage/p1/islet-00000001/disk.qcow2"}}
	refused, _ := refuseSuspended(vaults, backup)
	if refused == nil || refused.Outcome != vaultv1.Outcome_OUTCOME_BUSY || refused.BackupError == "" {
		t.Fatalf("backup on a suspended vault: %v", refused)
	}
	for _, op := range []vaultv1.Operation{vaultv1.Operation_OPERATION_CLOSE, vaultv1.Operation_OPERATION_REMOVE, vaultv1.Operation_OPERATION_PUBLISH_ISLET_STORAGE} {
		if refused, _ := refuseSuspended(vaults, &vaultv1.Request{Operation: op, Person: "p1"}); refused == nil || refused.Outcome != vaultv1.Outcome_OUTCOME_BUSY {
			t.Fatalf("%s on a suspended vault: %v", op, refused)
		}
	}
	for _, op := range []vaultv1.Operation{vaultv1.Operation_OPERATION_STATE, vaultv1.Operation_OPERATION_RESUME, vaultv1.Operation_OPERATION_VERIFY, vaultv1.Operation_OPERATION_TOKEN} {
		if refused, _ := refuseSuspended(vaults, &vaultv1.Request{Operation: op, Person: "p1"}); refused != nil {
			t.Fatalf("%s refused on a suspended vault: %v", op, refused)
		}
	}
	other := &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_MANAGED_BACKUP,
		ManagedBackup: &vaultv1.ManagedBackup{Disk: "/run/osixia-atoll/islet-storage/p2/islet-00000001/disk.qcow2"}}
	if refused, _ := refuseSuspended(vaults, other); refused != nil {
		t.Fatalf("backup of another person refused: %v", refused)
	}
}
