package backups

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tool(t *testing.T, name string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Skipf("%s is not installed", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

// runCommand runs a tool as the hooks of a test do, unconfined.
func runCommand(ctx context.Context, executable string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, executable, args...).Output()
	return string(out), err
}

func testStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	base, disk := filepath.Join(dir, "base.qcow2"), filepath.Join(dir, "disk.qcow2")
	tool(t, "qemu-img", "create", "-f", "qcow2", base, "16M")
	tool(t, "qemu-io", "-f", "qcow2", "-c", "write -P 0x11 0 64k", base)
	tool(t, "qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", base, disk)
	s := &Store{Disk: disk, NVRAM: filepath.Join(dir, "nvram"), Machine: "test-vm:firmware"}
	if err := os.WriteFile(s.NVRAM, []byte("firmware A"), 0o600); err != nil {
		t.Fatal(err)
	}
	return s, base
}

func writeState(t *testing.T, s *Store, pattern, firmware string) {
	t.Helper()
	tool(t, "qemu-io", "-f", "qcow2", "-c", "write -P "+pattern+" 0 64k", s.Disk)
	if err := os.WriteFile(s.NVRAM, []byte(firmware), 0o600); err != nil {
		t.Fatal(err)
	}
}

func checkState(t *testing.T, s *Store, pattern, firmware string) {
	t.Helper()
	tool(t, "qemu-io", "-r", "-f", "qcow2", "-c", "read -P "+pattern+" 0 64k", s.Disk)
	b, err := os.ReadFile(s.NVRAM)
	if err != nil || string(b) != firmware {
		t.Fatalf("firmware %q, %v; want %q", b, err, firmware)
	}
}

func TestRestoreSharesDiskAndKeepsUndo(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	initial, _ := os.Stat(s.Disk)
	a, err := s.Create(ctx, "Avant mes changements")
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(s.Disk)
	if after.Size()-initial.Size() > 1<<20 {
		t.Fatal("creating a point copied the disk instead of sharing clusters")
	}
	writeState(t, s, "0x22", "firmware B")
	b, err := s.Create(ctx, "Deuxième")
	if err != nil {
		t.Fatal(err)
	}
	writeState(t, s, "0x33", "firmware C")
	if err := s.Restore(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	checkState(t, s, "0x11", "firmware A")
	points, err := s.List()
	if err != nil || len(points) != 3 {
		t.Fatalf("points %+v, %v", points, err)
	}
	undo := ""
	for _, p := range points {
		if p.Name == "Avant restauration" {
			undo = p.ID
		}
	}
	if undo == "" {
		t.Fatal("missing undo point")
	}
	if err := s.Restore(ctx, undo); err != nil {
		t.Fatal(err)
	}
	checkState(t, s, "0x33", "firmware C")
	if err := s.Delete(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(ctx, b.ID); err == nil {
		t.Fatal("restored a deleted point")
	}
	checkState(t, s, "0x33", "firmware C")
	tool(t, "qemu-img", "check", "-f", "qcow2", s.Disk)
}

func TestRestoreFailureRollsBackDiskAndFirmware(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	a, err := s.Create(ctx, "A")
	if err != nil {
		t.Fatal(err)
	}
	writeState(t, s, "0x22", "firmware B")
	// Simulate failure after the disk has already been switched. Recovery
	// must not leave the old firmware with a newly restored disk.
	s.command = func(ctx context.Context, args ...string) (string, error) {
		out, err := runCommand(ctx, "/usr/bin/qemu-img", args...)
		if len(args) > 2 && args[0] == "snapshot" && args[1] == "-a" && args[2] == snapshot(a.ID) {
			return out, errors.New("interrupted after disk restore")
		}
		return out, err
	}
	if err := s.Restore(ctx, a.ID); err == nil {
		t.Fatal("expected restore failure")
	}
	checkState(t, s, "0x22", "firmware B")
	if _, err := os.Stat(filepath.Join(s.root(), "restore.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal remains after rollback: %v", err)
	}
}

func TestRecoverAfterProcessRestart(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	a, err := s.Create(ctx, "A")
	if err != nil {
		t.Fatal(err)
	}
	writeState(t, s, "0x22", "firmware B")
	before, err := s.Create(ctx, "Avant restauration")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(s.root(), "restore.json"), before); err != nil {
		t.Fatal(err)
	}
	tool(t, "qemu-img", "snapshot", "-a", snapshot(a.ID), s.Disk)
	// A fresh store after a crash sees a half-restored pair and recovers it.
	restarted := &Store{Disk: s.Disk, NVRAM: s.NVRAM, Machine: s.Machine}
	if err := restarted.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	checkState(t, s, "0x22", "firmware B")
}

func TestRejectChangedBaseAndDamagedFirmware(t *testing.T) {
	for _, what := range []string{"base", "firmware", "machine", "disk"} {
		t.Run(what, func(t *testing.T) {
			s, base := testStore(t)
			ctx := context.Background()
			a, err := s.Create(ctx, "A")
			if err != nil {
				t.Fatal(err)
			}
			writeState(t, s, "0x22", "firmware B")
			switch what {
			case "base":
				tool(t, "qemu-io", "-f", "qcow2", "-c", "write -P 0x44 64k 64k", base)
			case "firmware":
				if err := os.WriteFile(filepath.Join(s.dir(a.ID), "nvram"), []byte("damaged"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "machine":
				s.Machine = "another-vm"
			case "disk":
				if err := os.Rename(s.Disk, s.Disk+".old"); err != nil {
					t.Fatal(err)
				}
				tool(t, "qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", base, s.Disk)
				writeState(t, s, "0x22", "firmware B")
			}
			if err := s.Restore(ctx, a.ID); err == nil {
				t.Fatal("unsafe restore was accepted")
			}
			checkState(t, s, "0x22", "firmware B")
		})
	}
}

func TestInvalidRequestsNeverChangeDisk(t *testing.T) {
	s, _ := testStore(t)
	for _, id := range []string{"", "../../disk.qcow2", strings.Repeat("a", 32)} {
		if err := s.Restore(context.Background(), id); err == nil {
			t.Fatalf("restored %q", id)
		}
		if err := s.Delete(context.Background(), id); err == nil {
			t.Fatalf("deleted %q", id)
		}
	}
	if _, err := s.Create(context.Background(), strings.Repeat("a", 81)); err == nil {
		t.Fatal("long label accepted")
	}
	checkState(t, s, "0x11", "firmware A")
}

func TestUsedFollowsThePoints(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	used := func() int64 {
		t.Helper()
		n, err := s.Used(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	writeState(t, s, "0x22", "firmware B")
	tool(t, "qemu-io", "-f", "qcow2", "-c", "write -P 0x22 1M 4M", s.Disk)
	a, err := s.Create(ctx, "A")
	if err != nil {
		t.Fatal(err)
	}
	// A new point shares every cluster with the current state.
	if n := used(); n > 1<<20 {
		t.Fatalf("a new point uses %d bytes", n)
	}
	// Overwritten, the old clusters stay for the point only.
	tool(t, "qemu-io", "-f", "qcow2", "-c", "write -P 0x33 1M 4M", s.Disk)
	if n := used(); n < 4<<20 || n > 6<<20 {
		t.Fatalf("an overwritten point uses %d bytes, want about 4 MiB", n)
	}
	if err := s.Delete(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if n := used(); n > 1<<20 {
		t.Fatalf("without points, %d bytes used", n)
	}
}

// The header of the disk is written by its islet: what it names is never
// reached as a socket nor read as another file than a QCOW2 one; the
// operations on the disk alone still work.
func TestRewrittenParentIsNotFollowed(t *testing.T) {
	dir, err := os.MkdirTemp("", "nbd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	reached := make(chan struct{}, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			reached <- struct{}{}
			c.Close()
		}
	}()
	for _, parent := range []string{
		"nbd+unix:///x?socket=" + sock,
		`json:{"driver":"qcow2","file":{"driver":"nbd","server":{"type":"unix","path":"` + sock + `"}}}`,
		"/etc/shadow",
		"firmware",
	} {
		t.Run(parent, func(t *testing.T) {
			s, _ := testStore(t)
			ctx := t.Context()
			a, err := s.Create(ctx, "A")
			if err != nil {
				t.Fatal(err)
			}
			if parent == "firmware" {
				parent = s.NVRAM
			}
			tool(t, "qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", parent, s.Disk)
			if _, err := s.Create(ctx, "B"); err == nil {
				t.Fatal("point created over a rewritten parent")
			}
			if err := s.Restore(ctx, a.ID); err == nil {
				t.Fatal("restored over a rewritten parent")
			}
			if _, err := s.Used(ctx); err != nil {
				t.Fatalf("used space of the disk alone: %v", err)
			}
			if points, err := s.List(); err != nil || len(points) != 1 {
				t.Fatalf("points %v, %v", points, err)
			}
		})
	}
	select {
	case <-reached:
		t.Fatal("the socket named by the disk was reached")
	case <-time.After(100 * time.Millisecond):
	}
}

func tpmStore(t *testing.T) *Store {
	t.Helper()
	s, _ := testStore(t)
	s.TPM = filepath.Join(filepath.Dir(s.Disk), "tpm2")
	if err := os.Mkdir(s.TPM, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{tpmPermanent: "keys A", ".lock": ""} {
		if err := os.WriteFile(filepath.Join(s.TPM, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestRestorePutsBackTheTPM(t *testing.T) {
	s := tpmStore(t)
	ctx := context.Background()
	point, err := s.Create(ctx, "avec TPM")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.dir(point.ID), "tpm", ".lock")); !os.IsNotExist(err) {
		t.Fatal("the lock of swtpm was copied")
	}
	// The keys change, and a file appears that the point did not have.
	if err := os.WriteFile(filepath.Join(s.TPM, tpmPermanent), []byte("keys B"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.TPM, "tpm2-00.volatilestate"), []byte("volatile"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(ctx, point.ID); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(s.TPM, tpmPermanent))
	if err != nil || string(b) != "keys A" {
		t.Fatalf("TPM state after restore: %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(s.TPM, "tpm2-00.volatilestate")); !os.IsNotExist(err) {
		t.Fatal("a file absent from the point stayed")
	}
	if _, err := os.Stat(filepath.Join(s.TPM, ".lock")); err != nil {
		t.Fatal("the lock of swtpm was removed:", err)
	}
}

func TestRecoverPutsBackTheTPM(t *testing.T) {
	s := tpmStore(t)
	ctx := context.Background()
	before, err := s.Create(ctx, "avant")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(s.root(), "restore.json"), before); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.TPM, tpmPermanent), []byte("half restored"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(s.TPM, tpmPermanent)); string(b) != "keys A" {
		t.Fatalf("TPM state after recovery: %q", b)
	}
}

func TestTPMStateIsNeverLeftOut(t *testing.T) {
	ctx := context.Background()
	// A state not found refuses the point, and leaves nothing behind.
	missing := tpmStore(t)
	if err := os.Remove(filepath.Join(missing.TPM, tpmPermanent)); err != nil {
		t.Fatal(err)
	}
	if _, err := missing.Create(ctx, "sans TPM"); err == nil {
		t.Fatal("accepted a point without the state of the TPM")
	}
	if points, err := missing.List(); err != nil || len(points) != 0 {
		t.Fatalf("points %v, %v", points, err)
	}
	// A link in the state is refused rather than followed.
	linked := tpmStore(t)
	if err := os.Symlink(linked.NVRAM, filepath.Join(linked.TPM, "tpm2-00.volatilestate")); err != nil {
		t.Fatal(err)
	}
	if _, err := linked.Create(ctx, "lien"); err == nil {
		t.Fatal("followed a link in the state of the TPM")
	}
	// A damaged copy is not restored.
	damaged := tpmStore(t)
	point, err := damaged.Create(ctx, "abîmée")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(damaged.dir(point.ID), "tpm", tpmPermanent), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := damaged.Restore(ctx, point.ID); err == nil {
		t.Fatal("restored a damaged copy of the TPM")
	}
	if b, _ := os.ReadFile(filepath.Join(damaged.TPM, tpmPermanent)); string(b) != "keys A" {
		t.Fatalf("the current TPM changed: %q", b)
	}
	// A point made before the VM had a TPM no longer shows.
	added, _ := testStore(t)
	if _, err := added.Create(ctx, "sans"); err != nil {
		t.Fatal(err)
	}
	added.TPM = filepath.Join(filepath.Dir(added.Disk), "tpm2")
	if points, err := added.List(); err != nil || len(points) != 0 {
		t.Fatalf("a point without the TPM still shows: %v, %v", points, err)
	}
}

func TestResetCapacityChecksReferenceBeforeReplacement(t *testing.T) {
	s, reference := testStore(t)
	ctx := t.Context()
	writeState(t, s, "0x44", "firmware C")
	if size, err := s.ResetCapacity(ctx, reference); err != nil || size != 16<<20 {
		t.Fatalf("capacity %d, error %v", size, err)
	}
	wrong := filepath.Join(filepath.Dir(s.Disk), "other.qcow2")
	tool(t, "qemu-img", "create", "-f", "qcow2", wrong, "16M")
	if _, err := s.ResetCapacity(ctx, wrong); err == nil {
		t.Fatal("unrelated reference accepted")
	}
	s.command = func(ctx context.Context, args ...string) (string, error) {
		if args[0] == "check" {
			return "", errors.New("damaged disk")
		}
		return runCommand(ctx, "/usr/bin/qemu-img", args...)
	}
	if _, err := s.ResetCapacity(ctx, reference); err == nil {
		t.Fatal("failed disk check ignored")
	}
	s.command = nil
	checkState(t, s, "0x44", "firmware C")
	if points, err := s.List(); err != nil || len(points) != 0 {
		t.Fatalf("validation changed backup state: %v, %v", points, err)
	}
}
func TestLastUsefulSkipsSafetyPoints(t *testing.T) {
	points := []Point{
		{Name: BeforeRestore, Created: 50},
		{Name: BeforeRestore, Created: 40},
		{Name: "Sauvegarde automatique", Created: 30, Automatic: true},
		{Name: "Avant les vacances", Created: 20},
	}
	if got := LastUseful(points); got != 30 {
		t.Fatalf("LastUseful = %d, want 30", got)
	}
	if got := LastUseful(points[:2]); got != 0 {
		t.Fatalf("LastUseful of safety points only = %d, want 0", got)
	}
	if got := LastUseful(nil); got != 0 {
		t.Fatalf("LastUseful of none = %d, want 0", got)
	}
}
