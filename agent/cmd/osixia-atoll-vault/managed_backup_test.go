package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/backups"
)

func TestManagedBackupUsesTheIsletAccount(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an ordinary test account")
	}
	if _, err := exec.LookPath("/usr/bin/qemu-img"); err != nil {
		t.Skip("qemu-img unavailable")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.qcow2")
	cmd := exec.Command("/usr/bin/qemu-img", "create", "-q", "-f", "qcow2", disk, "1M")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("test disk: %v: %s", err, out)
	}
	req := &vaultv1.ManagedBackup{
		Action: "save", Argument: "Essai", Disk: disk, Machine: "demo",
		Uid: uint32(os.Geteuid()), Gid: uint32(os.Getegid()),
	}
	if _, err := managedBackupDo(req); err != nil {
		t.Fatal(err)
	}
	req.Action = "list"
	data, err := managedBackupDo(req)
	if err != nil {
		t.Fatal(err)
	}
	var report struct{ Points []backups.Point }
	if err := json.Unmarshal(data, &report); err != nil || len(report.Points) != 1 || report.Points[0].Name != "Essai" {
		t.Fatalf("unexpected backup report %q: %v", data, err)
	}
	req.Uid++
	if _, err := managedBackupDo(req); err == nil {
		t.Fatal("worker accepted a backup for a different account")
	}
}
