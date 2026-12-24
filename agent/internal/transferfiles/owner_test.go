package transferfiles

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// A file of root is read only where the caller trusts it, one of a third
// account never.
func TestTrustRootAcceptsOneFileOfRoot(t *testing.T) {
	tree := &Tree{uid: 1000}
	tree.TrustRoot("uefi-vars.fd")
	for _, c := range []struct {
		name string
		uid  uint32
		dir  bool
		want bool
	}{
		{"disk.qcow2", 1000, false, true},
		{"disk.qcow2", 0, false, false},
		{"uefi-vars.fd", 1000, false, true},
		{"uefi-vars.fd", 0, false, true},
		{"uefi-vars.fd", 1001, false, false},
		{"uefi-vars.fd", 0, true, false},
	} {
		if got := tree.owned(c.name, c.uid, c.dir); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestUnderChecksTheDirectory(t *testing.T) {
	open := func(path string) *os.File {
		t.Helper()
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		return os.NewFile(uintptr(fd), path)
	}
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/file", []byte("kept"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Under(open(dir), os.Getuid()+1); err == nil {
		t.Fatal("a directory of another account accepted")
	}
	if _, err := Under(open(dir+"/file"), os.Getuid()); err == nil {
		t.Fatal("a file accepted as a directory")
	}
	tree, err := Under(open(dir), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close()
	f, err := tree.Read("file")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
}
