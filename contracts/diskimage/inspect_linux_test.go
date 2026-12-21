package diskimage

import (
	"context"
	"os/exec"
	"path/filepath"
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
