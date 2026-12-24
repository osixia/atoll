package nolink

import (
	"bytes"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDir(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "file"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, good := range []string{"/", real, real + "/sub"} {
		fd, err := Dir(good)
		if err != nil {
			t.Fatalf("%s: %v", good, err)
		}
		var got, want unix.Stat_t
		if err := errors.Join(unix.Fstat(fd, &got), unix.Stat(good, &want), unix.Close(fd)); err != nil || got.Ino != want.Ino || got.Dev != want.Dev {
			t.Fatalf("%s: another directory opened: %v", good, err)
		}
	}
	for _, bad := range []string{"", "real", dir + "/link", dir + "/link/sub", real + "/file", real + "/none", real + "/../link", real + "/", dir + "//real", "/proc/self/cwd", "/proc/self/root/proc"} {
		if fd, err := Dir(bad); err == nil {
			unix.Close(fd)
			t.Errorf("%q opened", bad)
		}
	}
}

func TestBeneath(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "a/b"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a/b/file"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	for link, to := range map[string]string{"link": "a", "a/up": "..", "a/b/other": "file", "abs": dir + "/a"} {
		if err := os.Symlink(to, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	top, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer top.Close()
	fd, err := Beneath(int(top.Fd()), "a/b/file", unix.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "file")
	defer f.Close()
	b := make([]byte, 8)
	if n, _ := f.Read(b); string(b[:n]) != "data" {
		t.Fatalf("read %q", b[:n])
	}
	for _, bad := range []string{"", ".", "..", "../x", "a/../a/b/file", "a//b/file", "/etc/passwd", "link/b/file", "abs/b/file", "a/up/a/b/file", "a/b/other", "a/b/file/x"} {
		if fd, err := Beneath(int(top.Fd()), bad, unix.O_RDONLY); err == nil {
			unix.Close(fd)
			t.Errorf("%q opened", bad)
		}
	}
}

func TestBeneathOneMount(t *testing.T) {
	root, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, name := range []string{"proc", "proc/version"} {
		if _, err := Beneath(int(root.Fd()), name, unix.O_RDONLY); !errors.Is(err, unix.EXDEV) {
			t.Errorf("%s, of another mount: %v", name, err)
		}
	}
}

const module = "github.com/osixia/atoll/"

var call = []byte("Openat2")

// TestNoOpenat2 keeps openat2 out of what runs in a unit with
// RestrictSUIDSGID=, where systemd answers ENOSYS to it: the programs whole,
// and of osixia-atoll-agent and osixia-atoll-vault, whose own services do not have
// the option, the files of their tasks that do, with all they import.
func TestNoOpenat2(t *testing.T) {
	top, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var file func(path string)
	pkg := func(dir string) {
		if seen[dir] {
			return
		}
		seen[dir] = true
		files, err := filepath.Glob(filepath.Join(top, dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no source: %v", dir, err)
		}
		for _, f := range files {
			if !strings.HasSuffix(f, "_test.go") {
				file(f)
			}
		}
	}
	file = func(path string) {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(src, call) {
			t.Errorf("%s calls openat2, refused in a unit with RestrictSUIDSGID=", path)
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range f.Imports {
			name, _ := strconv.Unquote(i.Path.Value)
			if dir, ok := strings.CutPrefix(name, module); ok {
				pkg(dir)
			}
		}
	}
	for _, dir := range []string{"agent/cmd/osixia-atoll-erase", "agent/cmd/osixia-atoll-audio", "agent/cmd/osixia-atoll-sound-relay",
		"ui/cmd/osixia-atoll-fetch", "ui/cmd/osixia-atoll-guest-gateway"} {
		pkg(dir)
	}
	// Its tasks: the seal and the check of the disks, dbx, the lock of root,
	// the names of the servers, the presence at the office, and the steps of an update.
	agent := filepath.Join(top, "agent/cmd/osixia-atoll-agent")
	tasks := []string{"root_lock.go", "diskseal.go", "dbx_update.go", "authenticated_disk.go"}
	steps, err := filepath.Glob(filepath.Join(agent, "system_*.go"))
	if err != nil || len(steps) == 0 {
		t.Fatal("no step of an update", err)
	}
	for _, f := range steps {
		if !strings.HasSuffix(f, "_test.go") {
			tasks = append(tasks, filepath.Base(f))
		}
	}
	slices.Sort(tasks)
	for _, name := range tasks {
		src, err := os.ReadFile(filepath.Join(agent, name))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(src, call) {
			t.Errorf("%s calls openat2, refused in a unit with RestrictSUIDSGID=", name)
		}
	}
	for _, dir := range []string{"bootchain", "efivar", "firmware", "isletupdate", "policystore", "tpmclear"} {
		pkg("agent/internal/" + dir)
	}
	for _, name := range []string{"vpn/server_dns.go", "vpn/office_check.go", "vpn/office_task.go", "vault/export.go", "vault/export_work.go"} {
		src, err := os.ReadFile(filepath.Join(top, "agent/internal", name))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(src, call) {
			t.Errorf("%s calls openat2, refused in a unit with RestrictSUIDSGID=", name)
		}
	}
}
