package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Built as it ships, static, osixia-atoll-fetch confined can neither read a
// file, nor create one, nor start a program, nor reach a socket of this
// computer or a port other than 443.
func TestConfinement(t *testing.T) {
	if testing.Short() {
		t.Skip("builds osixia-atoll-fetch")
	}
	exe := filepath.Join(t.TempDir(), "osixia-atoll-fetch")
	build := exec.Command("go", "build", "-o", exe, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Run("MDM", func(t *testing.T) {
		file, err := os.CreateTemp(t.TempDir(), "output")
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if _, err := file.WriteString("unchanged"); err != nil {
			t.Fatal(err)
		}
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(pair[0])
		channel := os.NewFile(uintptr(pair[1]), "channel")
		defer channel.Close()
		for _, files := range [][]*os.File{nil, {file}, {channel}} {
			cmd := exec.Command(exe, "--mdm")
			cmd.ExtraFiles = files
			cmd.Stdin = strings.NewReader("invalid download request")
			out, err := cmd.CombinedOutput()
			want := "missing private agent channel"
			if len(files) == 1 && files[0] == channel && os.Geteuid() == 0 {
				want = "must run unprivileged"
			}
			if err == nil || !strings.Contains(string(out), want) {
				t.Fatalf("unexpected MDM result: %v %s", err, out)
			}
		}
		if b, err := os.ReadFile(file.Name()); err != nil || string(b) != "unchanged" {
			t.Fatalf("download file changed: %v %q", err, b)
		}
	})
	out, err := exec.Command(exe, "-check").CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(string(out), "landlock 0 ") {
		t.Log("this system has no Landlock: only seccomp was checked")
	}
}
