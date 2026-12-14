package transferfiles

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func described(name string, data []byte) File {
	sum := sha256.Sum256(data)
	return File{Path: name, Size: int64(len(data)), Print: hex.EncodeToString(sum[:])}
}
func TestScanDoesNotFollowLinksOrSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "private")
	if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ok"), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	tree, err := Open(dir, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close()
	files, err := tree.Scan(context.Background(), func(string, bool) bool { return true })
	if err != nil || len(files) != 1 || !reflect.DeepEqual(files[0], described("ok", []byte("hello"))) {
		t.Fatalf("scan: %+v %v", files, err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := tree.Scan(context.Background(), func(string, bool) bool { return true }); err == nil {
		t.Fatal("link accepted")
	}
	if _, err := tree.Read("link"); err == nil {
		t.Fatal("outside file read")
	}
	if _, err := tree.Scan(context.Background(), func(name string, _ bool) bool { return name != "link" }); err != nil {
		t.Fatal("excluded link was followed", err)
	}
	os.Remove(filepath.Join(dir, "link"))
	if err := os.Link(outside, filepath.Join(dir, "hard")); err != nil {
		t.Fatal(err)
	}
	if _, err := tree.Read("hard"); err == nil {
		t.Fatal("hard link read")
	}
	os.Remove(filepath.Join(dir, "hard"))
	if err := unix.Mkfifo(filepath.Join(dir, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := tree.Read("fifo"); err == nil {
		t.Fatal("special file read")
	}
}
func TestStageUsesDescriptorsAndDoesNotReplaceData(t *testing.T) {
	base := t.TempDir()
	parent := filepath.Join(base, "person")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	stage, err := NewStage(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	data := []byte("personal data")
	f, err := stage.Create(described("folder/file", data))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = f.Sync(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err = stage.Create(described("../outside", data)); err == nil {
		t.Fatal("traversal created")
	}
	moved := filepath.Join(base, "moved")
	if err = os.Rename(parent, moved); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err = os.Symlink(outside, parent); err != nil {
		t.Fatal(err)
	}
	if err = stage.Publish(filepath.Join(parent, "restored"), os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	stage.Close()
	got, err := os.ReadFile(filepath.Join(moved, "restored/folder/file"))
	if err != nil || string(got) != string(data) {
		t.Fatalf("publish: %q %v", got, err)
	}
	if list, err := os.ReadDir(outside); err != nil || len(list) != 0 {
		t.Fatal("write redirected outside tree")
	}
	next, err := NewStage(moved)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err = next.Publish(filepath.Join(moved, "restored"), os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("existing data replaced")
	}
}
func TestManifestPaths(t *testing.T) {
	good := described("file", nil)
	for _, name := range []string{"", ".", "..", "../a", "a/../../b", "/etc/passwd", "a//b", "a\\b", "a/./b", "a\x00b"} {
		bad := good
		bad.Path = name
		if Validate([]File{bad}) == nil {
			t.Fatalf("path %q accepted", name)
		}
	}
	for _, files := range [][]File{{good, good}, {good, described("file/child", nil)}, {described("file/child", nil), good}} {
		if Validate(files) == nil {
			t.Fatal("ambiguous paths accepted")
		}
	}
}

func TestScanSparseDiskDoesNotReadItsHoles(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "disk"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("header"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("end"), (64<<30)-3); err != nil {
		t.Fatal(err)
	}
	f.Close()
	tree, err := Open(dir, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close()
	files, err := tree.Scan(context.Background(), func(string, bool) bool { return true })
	if err != nil || len(files) != 1 {
		t.Fatal(err)
	}
	if !files[0].Sparse || files[0].StoredSize() > 64<<10 {
		t.Fatal("sparse disk expanded during export")
	}
}
