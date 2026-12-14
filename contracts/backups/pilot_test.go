package backups

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"
)

func TestIsletPilotBackupStore(t *testing.T) {
	disk, vars := os.Getenv("OSIXIA_ATOLL_ISLET_PILOT_DISK"), os.Getenv("OSIXIA_ATOLL_ISLET_PILOT_NVRAM")
	if disk == "" || vars == "" {
		t.Skip("called on a stopped disposable islet by the libvirt integration test")
	}
	if os.Geteuid() == 0 {
		t.Fatal("the backup tool must run without root privileges")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := Store{Disk: disk, NVRAM: vars, Machine: "islet-pilot"}
	before, err := os.ReadFile(vars)
	if err != nil {
		t.Fatal(err)
	}
	point, err := s.Create(ctx, "Sauvegarde de l’îlot pilote")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runCommand(ctx, "/usr/bin/qemu-io", "-f", "qcow2", "-c", "write -P 0x5a 0 512", disk); err != nil {
		t.Fatalf("modify the disposable guest disk: %v: %s", err, out)
	}
	if err := os.WriteFile(vars, []byte("changed firmware"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(ctx, point.ID); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(vars)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("firmware variables were not restored: %v", err)
	}
	t.Log("Atoll created and restored a backup under the islet UID")
}
