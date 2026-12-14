package usbvm

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/sysvm"
)

// fakeImage writes an image and its manifest, and returns the configuration
// of a VM named name that starts from it.
func fakeImage(t *testing.T, name string) Config {
	dir := t.TempDir()
	manifest := ""
	for _, f := range []string{"vmlinuz", "initramfs.cpio"} {
		content := []byte("the " + f)
		if err := os.WriteFile(filepath.Join(dir, f), content, 0644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		manifest += fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), f)
	}
	if err := os.WriteFile(filepath.Join(dir, sysvm.Manifest), []byte(manifest), 0644); err != nil {
		t.Fatal(err)
	}
	return Config{Name: name, Kernel: filepath.Join(dir, "vmlinuz"), Initramfs: filepath.Join(dir, "initramfs.cpio")}
}
