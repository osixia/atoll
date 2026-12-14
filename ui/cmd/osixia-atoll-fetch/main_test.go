package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
	out, err := exec.Command(exe, "-check").CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(string(out), "landlock 0 ") {
		t.Log("this system has no Landlock: only seccomp was checked")
	}
}
