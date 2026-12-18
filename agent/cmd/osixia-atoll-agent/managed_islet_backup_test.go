package main

import (
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/isletdomain"
)

func TestTransientDiskStartsWithoutEnablingBackups(t *testing.T) {
	d := isletdomain.Domain{
		ID: "islet-00000001", UID: 64001, GID: 64001, PrivateDisk: true, Transient: true,
		Disk:      agentipc.IsletStorage + "/0123456789abcdef/islet-00000001/disk.qcow2",
		NVRAM:     agentipc.IsletStorage + "/0123456789abcdef/islet-00000001/uefi-vars.fd",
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
