package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A card put in is shown, one put in after it takes its place, one taken out
// is hidden; an internal memory never is. Ejected by an islet, the same card
// is put back without being plugged in anew.
func TestCardShown(t *testing.T) {
	root := t.TempDir()
	c := &cardReader{block: filepath.Join(root, "block"), gadget: filepath.Join(root, "gadget"), dev: "/dev"}
	write := func(path, value string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The files configfs makes with their directories.
	for _, f := range []string{"UDC", "idVendor", "idProduct", "strings/0x409/product", "strings/0x409/serialnumber"} {
		write(filepath.Join(c.gadget, f), "")
	}
	for _, f := range []string{"removable", "inquiry_string", "ro", "file", "forced_eject"} {
		write(c.lun(f), "")
	}
	card := func(kind, sequence, ro string) {
		disk := filepath.Join(c.block, "mmcblk0")
		write(filepath.Join(disk, "device/type"), kind+"\n")
		write(filepath.Join(disk, "device/cid"), "0123456789abcdef0123456789abcdef\n")
		write(filepath.Join(disk, "size"), "2048\n")
		write(filepath.Join(disk, "diskseq"), sequence+"\n")
		write(filepath.Join(disk, "ro"), ro+"\n")
	}
	update := func() {
		t.Helper()
		if err := c.update(); err != nil {
			t.Fatal(err)
		}
	}
	value := func(path string) string {
		b, _ := os.ReadFile(path)
		return strings.TrimSpace(string(b))
	}
	udc := filepath.Join(c.gadget, "UDC")
	card("MMC", "1", "0")
	if update(); c.shown != "" || value(udc) != "" {
		t.Fatal("internal memory shown")
	}
	card("SD", "2", "1")
	if update(); value(udc) != cardUDC || value(c.lun("file")) != "/dev/mmcblk0" || value(c.lun("ro")) != "1" ||
		value(filepath.Join(c.gadget, "strings/0x409/serialnumber")) != "0123456789ABCDEF0123456789ABCDEF" {
		t.Fatal("card not shown read-only, with its number")
	}
	card("SD", "3", "0")
	if update(); value(c.lun("ro")) != "0" || value(c.lun("forced_eject")) != "1" {
		t.Fatal("the next card did not take the place of the first")
	}
	write(c.lun("file"), "\n")
	if c.back(); value(c.lun("file")) != "/dev/mmcblk0" {
		t.Fatal("ejected card not put back")
	}
	if err := os.RemoveAll(filepath.Join(c.block, "mmcblk0")); err != nil {
		t.Fatal(err)
	}
	if update(); c.shown != "" || value(udc) != "" {
		t.Fatal("card taken out still shown")
	}
	write(c.lun("file"), "\n")
	if c.back(); value(c.lun("file")) != "" {
		t.Fatal("card taken out put back")
	}
}
