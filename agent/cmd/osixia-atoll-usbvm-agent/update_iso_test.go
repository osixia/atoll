package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/installmedia"
)

func TestISOUpdateDocuments(t *testing.T) {
	if _, err := exec.LookPath("xorriso"); err != nil {
		t.Skip("xorriso unavailable")
	}
	tmp := t.TempDir()
	files := filepath.Join(tmp, "files")
	write := func(name string, data []byte) {
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	esp := filepath.Join(tmp, "esp")
	write(esp, make([]byte, 32768))

	object := "repo/objects/01/" + strings.Repeat("a", 62)
	entries := map[string][]byte{
		"uki/" + installmedia.ManifestName:                []byte("document"),
		"uki/" + installmedia.SignatureName:               bytes.Repeat([]byte{1}, 64),
		"uki/" + installmedia.UKIName("2026.1+test", "a"): bytes.Repeat([]byte("binary"), 100000),
		object + ".commit":                                []byte("commit"),
		object + ".commitmeta":                            []byte("metadata"),
		object + ".filez":                                 []byte("file"),
		object + ".dirtree":                               []byte("tree"),
		object + ".dirmeta":                               []byte("directory"),
	}
	for name, data := range entries {
		dst := filepath.Join(files, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			t.Fatal(err)
		}
		write(dst, data)
	}
	write(filepath.Join(files, "organization.atollorg"), []byte("ignored"))

	iso := filepath.Join(tmp, "image.iso")
	cmd := exec.CommandContext(t.Context(), "xorriso", "-as", "mkisofs", "-o", iso, "-iso-level", "3", "-R", "-J", "-joliet-long", "-partition_offset", "16", "-appended_part_as_gpt", "-append_partition", "2", "0xef", esp, "-e", "--interval:appended_partition_2:all::", "-no-emul-boot", files)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	image, err := os.ReadFile(iso)
	if err != nil {
		t.Fatal(err)
	}
	read, err := openUpdateISO(bytes.NewReader(image))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range entries {
		member, err := read.Member(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := io.ReadAll(member)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %v, got %d bytes", name, err, len(got))
		}
	}
	for _, bad := range []string{"../manifest.json", "uki/../organization.atollorg", "organization.atollorg", object + ".file", object + ".filez/other", "repo/objects/01/foo.filez"} {
		if _, err := read.Member(bad); err == nil {
			t.Fatalf("unexpected member %s", bad)
		}
	}
	supplementary := bytes.Index(image, []byte("\x02CD001\x01"))
	if supplementary < 0 {
		t.Fatal("missing Joliet descriptor")
	}
	for _, at := range []int{16 * isoBlock, 16*isoBlock + 84, 16*isoBlock + 156 + 10, supplementary + 88, supplementary + 84, supplementary + 156 + 10} {
		bad := bytes.Clone(image)
		bad[at] ^= 1
		if _, err := openUpdateISO(bytes.NewReader(bad)); err == nil {
			t.Fatal("corrupt descriptor", at)
		}
	}
	// Keep both size encodings consistent to exercise the member bounds.
	for _, size := range []uint32{0, installmedia.MaxManifestSize + 1, 1 << 30} {
		iso := read.(*updateISO)
		if _, err := iso.Member("uki/manifest.json"); err != nil {
			t.Fatal(err)
		}
		record := iso.cache[1].records["manifest.json"]
		old := bytes.Clone(record)
		binary.LittleEndian.PutUint32(record[10:], size)
		binary.BigEndian.PutUint32(record[14:], size)
		if _, err := iso.Member("uki/manifest.json"); err == nil {
			t.Fatal("invalid size", size)
		}
		copy(record, old)
	}
}

func TestISOInvalidDirectory(t *testing.T) {
	// Two identical directory entries must not select either one.
	image := make([]byte, isoBlock*32)
	record := image[17*isoBlock : 17*isoBlock+40]
	record[0], record[25], record[32] = 40, 2, 6
	copy(record[33:], []byte{0, 'u', 0, 'k', 0, 'i'})
	binary.LittleEndian.PutUint32(record[2:], 18)
	binary.BigEndian.PutUint32(record[6:], 18)
	binary.LittleEndian.PutUint32(record[10:], isoBlock)
	binary.BigEndian.PutUint32(record[14:], isoBlock)
	root := isoExtent{start: 17 * isoBlock, size: isoBlock}
	lookup := func() error {
		iso := updateISO{r: bytes.NewReader(image), volume: int64(len(image))}
		list, err := iso.directory(root, 0)
		if err != nil {
			return err
		}
		_, err = isoRecord(list["uki"], true, iso.volume)
		return err
	}
	if err := lookup(); err != nil {
		t.Fatal(err)
	}
	copy(image[17*isoBlock+40:], record)
	if lookup() == nil {
		t.Fatal("ambiguous member")
	}
	clear(image[17*isoBlock+40:])
	record[0] = 33
	if lookup() == nil {
		t.Fatal("short directory record")
	}
	record[0] = 40
	for _, pos := range []int{1, 6, 14, 25, 26, 27, 32} {
		record[pos] ^= 0xff
		if lookup() == nil {
			t.Fatal("invalid record", pos)
		}
		record[pos] ^= 0xff
	}
}
