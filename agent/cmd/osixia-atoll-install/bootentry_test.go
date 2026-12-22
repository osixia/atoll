package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// espFixture: the EFI partition vda1 of vda, 4 KiB blocks, as sysfs has
// it.
func espFixture(t *testing.T) (string, part) {
	dir := t.TempDir()
	disk := filepath.Join(dir, "devices", "vda")
	partDir := filepath.Join(disk, "vda1")
	os.MkdirAll(partDir, 0o755)
	os.MkdirAll(filepath.Join(disk, "queue"), 0o755)
	os.WriteFile(filepath.Join(disk, "queue/logical_block_size"), []byte("4096\n"), 0o644)
	os.WriteFile(filepath.Join(partDir, "partition"), []byte("1\n"), 0o644)
	os.WriteFile(filepath.Join(partDir, "start"), []byte("2048\n"), 0o644)
	os.WriteFile(filepath.Join(partDir, "size"), []byte("1048576\n"), 0o644)
	class := filepath.Join(dir, "class")
	os.MkdirAll(class, 0o755)
	os.Symlink(partDir, filepath.Join(class, "vda1"))
	return class, part{Node: "/dev/vda1", UUID: "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"}
}

// The entry of systemd-boot on the EFI partition: active, named, its
// partition by number, place in blocks and GPT UUID as the firmware keeps
// it, then its file; BootNext to it; made again, the same entry.
func TestBootNext(t *testing.T) {
	class, esp := espFixture(t)
	c := chainPaths{efivars: t.TempDir()}
	os.WriteFile(filepath.Join(c.efivars, "Boot0000-"+efiGlobal), []byte{7, 0, 0, 0, 1, 2, 3}, 0o644)
	if err := c.bootNext(class, esp); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(c.efivars, "Boot0001-"+efiGlobal))
	if err != nil {
		t.Fatal(err)
	}
	option := b[4:]
	name := utf16z(bootEntryName)
	if binary.LittleEndian.Uint32(option) != 1 || !bytes.Equal(option[6:6+len(name)], name) {
		t.Fatalf("%x", option)
	}
	paths := option[6+len(name):]
	if int(binary.LittleEndian.Uint16(option[4:])) != len(paths) || !bytes.Equal(paths[:4], []byte{4, 1, 42, 0}) {
		t.Fatalf("%x", paths)
	}
	if binary.LittleEndian.Uint32(paths[4:]) != 1 || binary.LittleEndian.Uint64(paths[8:]) != 2048*512/4096 || binary.LittleEndian.Uint64(paths[16:]) != 1048576*512/4096 {
		t.Fatalf("%x", paths[:42])
	}
	guid := []byte{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b}
	if !bytes.Equal(paths[24:40], guid) || paths[40] != 2 || paths[41] != 2 {
		t.Fatalf("%x", paths[24:42])
	}
	file := utf16z(bootLoaderPath)
	if !bytes.Equal(paths[42:46], []byte{4, 4, byte(4 + len(file)), 0}) || !bytes.Equal(paths[46:46+len(file)], file) || !bytes.Equal(paths[46+len(file):], []byte{0x7f, 0xff, 4, 0}) {
		t.Fatalf("%x", paths[42:])
	}
	next, _ := os.ReadFile(filepath.Join(c.efivars, "BootNext-"+efiGlobal))
	if !bytes.Equal(next, []byte{7, 0, 0, 0, 1, 0}) {
		t.Fatalf("%x", next)
	}
	if err := c.bootNext(class, esp); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(c.efivars, "Boot0002-"+efiGlobal)); !os.IsNotExist(err) {
		t.Fatal("a second entry")
	}
	if _, err := espLoadOption(class, part{Node: "/dev/vda1", UUID: "not a uuid"}); err == nil {
		t.Fatal("bad UUID taken")
	}
}
