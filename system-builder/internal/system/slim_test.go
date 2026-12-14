package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The modules are decompressed before depmod lists them again, both
// before the initramfs; the copyright files and French and English
// translations stay.
func TestSlimSteps(t *testing.T) {
	steps := slimSteps("/work/tree", "6.19.0-1-amd64")
	lines := make([]string, len(steps))
	for i, s := range steps {
		lines[i] = strings.Join(s, " ")
	}
	want := []string{
		"find /work/tree/usr/lib/modules/6.19.0-1-amd64 -name *.ko.xz -exec unxz -q {} +",
		"depmod -a -b /work/tree -C /work/tree/etc/depmod.d -C /work/tree/usr/lib/depmod.d 6.19.0-1-amd64",
		"find /work/tree/usr/share/doc -mindepth 1 ! -type d ! -xtype d ! -name copyright -delete",
		"find /work/tree/usr/share/doc -mindepth 1 -type d -empty -delete",
		"rm -rf /work/tree/usr/share/man /work/tree/usr/share/info /work/tree/usr/share/help",
		"find /work/tree/usr/share/locale -mindepth 1 -maxdepth 1 ! -name locale.alias ! -name fr ! -name fr_* ! -name en ! -name en_* -exec rm -rf {} +",
	}
	if len(lines) != len(want) {
		t.Fatalf("steps:\n%s", strings.Join(lines, "\n"))
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("step %d: %q, want %q", i, lines[i], want[i])
		}
	}
}

func TestCompressedModule(t *testing.T) {
	for name, want := range map[string]bool{
		"e1000e.ko.xz": true, "e1000e.ko.zst": true, "e1000e.ko.gz": true,
		"e1000e.ko": false, "modules.dep": false, "fw.bin.xz": false,
	} {
		if compressedModule(name) != want {
			t.Error(name)
		}
	}
}

func TestCheckModules(t *testing.T) {
	write := func(dir, name, content string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	good := t.TempDir()
	write(good, "kernel/net/a.ko", "")
	write(good, "kernel/net/b.ko", "")
	write(good, "modules.dep", "kernel/net/a.ko: kernel/net/b.ko\nkernel/net/b.ko:\n")
	if err := checkModules(good); err != nil {
		t.Fatal(err)
	}

	left := t.TempDir()
	write(left, "kernel/net/a.ko", "")
	write(left, "kernel/net/b.ko.zst", "")
	write(left, "modules.dep", "kernel/net/a.ko:\n")
	if err := checkModules(left); err == nil {
		t.Fatal("a compressed module accepted")
	}

	stale := t.TempDir()
	write(stale, "kernel/net/a.ko", "")
	write(stale, "modules.dep", "kernel/net/a.ko: kernel/net/b.ko.xz\n")
	if err := checkModules(stale); err == nil {
		t.Fatal("a modules.dep naming a compressed module accepted")
	}

	empty := t.TempDir()
	write(empty, "modules.dep", "")
	if err := checkModules(empty); err == nil {
		t.Fatal("a kernel without modules accepted")
	}
}
