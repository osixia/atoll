package sysvm

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImageVersionIncludesKernelAndInitramfs(t *testing.T) {
	dir := t.TempDir()
	kernel, initramfs := filepath.Join(dir, "vmlinuz"), filepath.Join(dir, "initramfs.cpio")
	if got := ImageVersion(kernel, initramfs); got != "" {
		t.Fatal("missing manifest has a version")
	}
	write := func(k, i string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, Manifest), []byte(k+"  vmlinuz\n"+i+"  initramfs.cpio\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	write(a, a)
	first := ImageVersion(kernel, initramfs)
	write(a, b)
	second := ImageVersion(kernel, initramfs)
	write(b, b)
	third := ImageVersion(kernel, initramfs)
	if len(first) != 64 || first == second || second == third {
		t.Fatal("different images share an identifier")
	}
	write("invalid", a)
	if got := ImageVersion(kernel, initramfs); got != "" {
		t.Fatal("invalid manifest has a version")
	}
}

func TestReadVersionsOnlyWhatTheManifestLists(t *testing.T) {
	dir := t.TempDir()
	kernel := filepath.Join(dir, "vmlinuz")
	versions := "osixia-atoll 0.1.0-dev+483a70f062f6.modified\nlinux:amd64 7.0.0-38.38\nwpasupplicant:amd64 2:2.11-0ubuntu5\n"
	write := func(content string, listed bool) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, Versions), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		manifest := strings.Repeat("a", 64) + "  vmlinuz\n"
		if listed {
			sum := sha256.Sum256([]byte(content))
			manifest += hex.EncodeToString(sum[:]) + "  " + Versions + "\n"
		}
		if err := os.WriteFile(filepath.Join(dir, Manifest), []byte(manifest), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(versions, true)
	version, tools, err := ReadVersions(kernel)
	if err != nil || version != "0.1.0-dev+483a70f062f6.modified" || len(tools) != 2 || tools[1] != (Tool{"wpasupplicant", "2:2.11-0ubuntu5"}) {
		t.Fatal(version, tools, err)
	}
	write(versions, false)
	if _, _, err := ReadVersions(kernel); err == nil {
		t.Error("versions outside the manifest read")
	}
	write(versions, true)
	if err := os.WriteFile(filepath.Join(dir, Versions), []byte(versions+"x 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadVersions(kernel); err == nil {
		t.Error("altered versions read")
	}
	for name, content := range map[string]string{
		"no product":      "linux 7.0.0\n",
		"twice":           "osixia-atoll 0.1.0\nlinux:amd64 1\nlinux:amd64 2\n",
		"space":           "osixia-atoll 0.1.0\nlinux:amd64 7.0 rc\n",
		"control":         "osixia-atoll 0.1.0\nlinux:amd64 7.0\x1b[31m\n",
		"upper-case name": "osixia-atoll 0.1.0\nLinux 7.0\n",
		"empty":           "",
	} {
		write(content, true)
		if _, _, err := ReadVersions(kernel); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
