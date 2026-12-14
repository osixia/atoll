package sysvm

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyImage(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(dir, Manifest), []byte(manifest), 0644); err != nil {
		t.Fatal(err)
	}
	kernel, initramfs := filepath.Join(dir, "vmlinuz"), filepath.Join(dir, "initramfs.cpio")
	if err := VerifyImage(kernel, initramfs); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(initramfs, []byte("another init"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyImage(kernel, initramfs); err == nil {
		t.Fatal("an altered image starts")
	}
	if err := os.Remove(filepath.Join(dir, Manifest)); err != nil {
		t.Fatal(err)
	}
	if err := VerifyImage(kernel, initramfs); err == nil {
		t.Fatal("an image without manifest starts")
	}
}
