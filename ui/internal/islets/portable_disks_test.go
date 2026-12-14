package islets

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPortableConversionRebuildsOnlyAdmittedChain(t *testing.T) {
	if _, err := exec.LookPath(qemuImg); err != nil {
		t.Skip("qemu-img unavailable")
	}
	dir := t.TempDir()
	base := filepath.Join(dir, "base.qcow2")
	source := filepath.Join(dir, "source.qcow2")
	output := filepath.Join(dir, "restored.qcow2")
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(qemuImg, args...).CombinedOutput(); err != nil {
			t.Fatalf("qemu: %v %s", err, out)
		}
	}
	run("create", "-f", "qcow2", base, "16M")
	run("create", "-f", "qcow2", "-F", "qcow2", "-b", base, source)
	ctx := context.Background()
	if _, err := rebasePortable(ctx, source, base, 16<<20); err != nil {
		t.Fatal(err)
	}
	if err := convertPortable(ctx, source, output, base, []string{base}, 16<<20); err != nil {
		t.Fatal(err)
	}
	if err := InspectPortableLayer(ctx, output, 16<<20); err != nil {
		t.Fatal(err)
	}
	// A declared ancestor is mandatory: QEMU may not follow an arbitrary
	// source backing path merely because it was named in received bytes.
	denied := filepath.Join(dir, "denied.qcow2")
	if err := convertPortable(ctx, source, denied, base, nil, 16<<20); err == nil {
		t.Fatal("read an unadmitted parent")
	}
	if _, err := os.Stat(base); err != nil {
		t.Fatal(err)
	}
	qemuIO, err := exec.LookPath("qemu-io")
	if err != nil {
		t.Skip("qemu-io unavailable")
	}
	layer := filepath.Join(dir, "layer.qcow2")
	run("create", "-f", "qcow2", "-F", "qcow2", "-b", base, layer)
	if out, err := exec.Command(qemuIO, "-f", "qcow2", "-c", "write -P 0x63 1M 64K", layer).CombinedOutput(); err != nil {
		t.Fatalf("qemu-io: %v %s", err, out)
	}
	run("rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", layer, source)
	merged := filepath.Join(dir, "merged.qcow2")
	if err := convertPortable(ctx, source, merged, base, []string{base, layer}, 16<<20); err != nil {
		t.Fatal(err)
	}
	run("compare", "-f", "qcow2", "-F", "qcow2", source, merged)
	if err := os.Remove(layer); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(qemuIO, "-f", "qcow2", "-c", "read -P 0x63 1M 64K", merged).CombinedOutput(); err != nil {
		t.Fatalf("qemu-io: %v %s", err, out)
	}
}
