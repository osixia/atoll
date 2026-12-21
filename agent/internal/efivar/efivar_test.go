package efivar

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const attrs = 0x01 | 0x02 | 0x04 | 0x20

// countingFile counts the writes on the file it opens.
type countingFile struct {
	io.WriteCloser
	writes *int
	fail   error
}

func (c countingFile) Write(b []byte) (int, error) {
	*c.writes++
	if c.fail != nil {
		return 0, c.fail
	}
	return c.WriteCloser.Write(b)
}

func counting(t *testing.T, fail error) *int {
	writes := new(int)
	open := openWrite
	t.Cleanup(func() { openWrite = open })
	openWrite = func(path string) (io.WriteCloser, error) {
		f, err := open(path)
		if err != nil {
			return nil, err
		}
		return countingFile{f, writes, fail}, nil
	}
	return writes
}

// fakeFlags stands for the inode flags of efivarfs, which the tests cannot
// set (CAP_LINUX_IMMUTABLE).
func fakeFlags(t *testing.T, flags uint32, failSet bool) *uint32 {
	get, set := getFlags, setFlags
	t.Cleanup(func() { getFlags, setFlags = get, set })
	getFlags = func(int) (uint32, error) { return flags, nil }
	setFlags = func(_ int, f uint32) error {
		if failSet {
			return errors.New("operation not permitted")
		}
		flags = f
		return nil
	}
	return &flags
}

// A variable absent is created, in one write of its attributes,
// little-endian, then its payload.
func TestWriteCreates(t *testing.T) {
	writes := counting(t, nil)
	path := filepath.Join(t.TempDir(), "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f")
	if err := Write(path, attrs, []byte("signed list")); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if !bytes.Equal(b, append([]byte{0x27, 0, 0, 0}, "signed list"...)) || *writes != 1 {
		t.Fatalf("%q in %d writes", b, *writes)
	}
}

// An existing variable, immutable, is written in one write, without
// truncation first (efivarfs would take it for a write of its own: the
// old bytes beyond the new value stay in an ordinary file), its flag
// cleared during the write and set again after.
func TestWriteExistingImmutable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "PK-8be4df61-93ca-11d2-aa0d-00e098032b8c")
	old := []byte("0123456789abcdefghijklmnop")
	os.WriteFile(path, old, 0o644)
	flags := fakeFlags(t, fsImmutable|0x1, false)
	var during uint32
	writes := new(int)
	open := openWrite
	t.Cleanup(func() { openWrite = open })
	openWrite = func(path string) (io.WriteCloser, error) {
		during = *flags
		f, err := open(path)
		return countingFile{f, writes, nil}, err
	}
	if err := Write(path, 0x01020304, []byte("new")); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	want := append([]byte{0x04, 0x03, 0x02, 0x01}, "new"...)
	want = append(want, old[len(want):]...)
	if !bytes.Equal(b, want) || *writes != 1 {
		t.Fatalf("%q in %d writes", b, *writes)
	}
	if during != 0x1 || *flags != fsImmutable|0x1 {
		t.Fatalf("flags %#x during, %#x after", during, *flags)
	}
}

// A failed write returns its error, naming the variable, and sets the
// immutable flag again.
func TestWriteFailureLocksAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c")
	os.WriteFile(path, []byte("old value"), 0o644)
	flags := fakeFlags(t, fsImmutable, false)
	writes := counting(t, errors.New("invalid argument"))
	err := Write(path, attrs, []byte("refused"))
	if err == nil || !strings.Contains(err.Error(), "invalid argument") || !strings.Contains(err.Error(), filepath.Base(path)) {
		t.Fatal(err)
	}
	if *flags != fsImmutable || *writes != 1 {
		t.Fatalf("flags %#x, %d writes", *flags, *writes)
	}
	if b, _ := os.ReadFile(path); string(b) != "old value" {
		t.Fatalf("%q", b)
	}
}

// The flag that cannot be cleared stops before any write.
func TestWriteUnlockRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db-d719b2cb-3d3a-4596-a3bc-dad00e67656f")
	os.WriteFile(path, []byte("old value"), 0o644)
	fakeFlags(t, fsImmutable, true)
	writes := counting(t, nil)
	if err := Write(path, attrs, []byte("x")); err == nil || !strings.Contains(err.Error(), "unlock") || *writes != 0 {
		t.Fatalf("%v, %d writes", err, *writes)
	}
}

// A link is never followed, nor a missing directory created.
func TestWriteRefusesLinkAndMissingDir(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "other")
	os.WriteFile(other, []byte("kept"), 0o644)
	link := filepath.Join(dir, "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f")
	os.Symlink(other, link)
	if err := Write(link, attrs, []byte("x")); err == nil {
		t.Fatal("link followed")
	}
	if b, _ := os.ReadFile(other); string(b) != "kept" {
		t.Fatalf("%q", b)
	}
	if err := Write(filepath.Join(dir, "none", "db"), attrs, []byte("x")); err == nil {
		t.Fatal("written in a missing directory")
	}
}
