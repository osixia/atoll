package diskimage

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// The parent a disk names is read as written, never opened: a protocol or a
// path elsewhere is only reported, for the caller to refuse.
func TestInspectBackingReadsTheHeaderWithoutFollowingIt(t *testing.T) {
	if _, err := exec.LookPath(qemuImg); err != nil {
		t.Skip("qemu-img unavailable")
	}
	dir := t.TempDir()
	alone := filepath.Join(dir, "alone.qcow2")
	if out, err := exec.Command(qemuImg, "create", "-q", "-f", "qcow2", alone, "1M").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := (Tools{}).InspectBacking(context.Background(), alone); err != nil {
		t.Skipf("confined inspection unavailable here: %v", err)
	}
	for name, parent := range map[string]string{
		"reference": "/var/lib/osixia-atoll/images/0000000000000000000000000000000000000000000000000000000000000000/reference.qcow2",
		"network":   `json:{"driver":"qcow2","file":{"driver":"nbd","server":{"type":"inet","host":"203.0.113.1","port":"10809"}}}`,
		"elsewhere": "/etc/shadow",
	} {
		disk := filepath.Join(dir, name+".qcow2")
		if err := CreateOverlay(context.Background(), filepath.Join(dir, "placeholder.qcow2"), disk, 1<<20); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(qemuImg, "rebase", "-q", "-u", "-f", "qcow2", "-F", "qcow2", "-b", parent, disk).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", name, err, out)
		}
		got, err := (Tools{}).InspectBacking(context.Background(), disk)
		if err != nil || got != parent {
			t.Fatalf("%s: %q, %v", name, got, err)
		}
	}
	got, err := (Tools{}).InspectBacking(context.Background(), alone)
	if err != nil || got != "" {
		t.Fatalf("no parent: %q, %v", got, err)
	}
	raw := filepath.Join(dir, "parent-raw.qcow2")
	if err := CreateOverlay(context.Background(), alone, raw, 1<<20); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(qemuImg, "rebase", "-q", "-u", "-f", "qcow2", "-F", "raw", "-b", alone, raw).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := (Tools{}).InspectBacking(context.Background(), raw); err == nil {
		t.Fatal("a parent of another format accepted")
	}
}

// The disk of an image is read through the descriptor the caller holds: a
// parent of another name, an external data file or another capacity refuse
// it, the parent never opened.
func TestInspectReference(t *testing.T) {
	if _, err := exec.LookPath(qemuImg); err != nil {
		t.Skip("qemu-img unavailable")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(qemuImg, args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	at := func(name string) string { return filepath.Join(dir, name) }
	const parent = "../../images/absent/reference.qcow2"
	run("create", "-q", "-f", "qcow2", at("alone"), "1M")
	run("create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", parent, "-u", at("layer"), "1M")
	run("create", "-q", "-f", "qcow2", "-o", "data_file="+at("data")+",data_file_raw=on", at("external"), "1M")
	for _, c := range []struct {
		name, backing string
		capacity      int64
		ok            bool
	}{
		{"alone", "", 1 << 20, true},
		{"alone", "", 2 << 20, false},
		{"alone", parent, 1 << 20, false},
		{"layer", parent, 1 << 20, true},
		{"layer", "", 1 << 20, false},
		{"layer", "../../images/other/reference.qcow2", 1 << 20, false},
		{"external", "", 1 << 20, false},
	} {
		f, err := os.Open(at(c.name))
		if err != nil {
			t.Fatal(err)
		}
		// Another file at its path changes nothing to what is read.
		if err := os.Rename(at(c.name), at(c.name)+".moved"); err != nil {
			t.Fatal(err)
		}
		err = Tools{}.InspectReference(context.Background(), f, c.capacity, c.backing)
		if (err == nil) != c.ok {
			t.Errorf("%s over %q, %d bytes: %v", c.name, c.backing, c.capacity, err)
		}
		if err := os.Rename(at(c.name)+".moved", at(c.name)); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
}

// Under another account, the disk is still read through the descriptor held,
// its directory being closed to that account, as an image about to be
// published is. Only root can start it.
func TestInspectReferenceUnderAnotherAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	disk := filepath.Join(t.TempDir(), "reference.qcow2")
	if out, err := exec.Command(qemuImg, "create", "-q", "-f", "qcow2", disk, "1M").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := errors.Join(os.Chmod(disk, 0444), os.Chmod(filepath.Dir(disk), 0700)); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(disk)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	other := Tools{Credential: &syscall.Credential{Uid: 1, Gid: 1}}
	if err := other.InspectReference(context.Background(), f, 1<<20, ""); err != nil {
		t.Fatal(err)
	}
}
