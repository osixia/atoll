package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePAM(t *testing.T, tree, dir, name string) {
	t.Helper()
	p := filepath.Join(tree, dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(name+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The services of /usr/lib/pam.d missing from /etc/pam.d are copied there,
// those already there kept; the build fails while one is missing, or one
// our ISO needs.
func TestPAMVendorServices(t *testing.T) {
	tree := t.TempDir()
	writePAM(t, tree, pamVendor, "systemd-user")
	writePAM(t, tree, pamVendor, "polkit-1")
	writePAM(t, tree, pamVendor, "login")
	writePAM(t, tree, pamEtc, "login")
	writePAM(t, tree, pamEtc, "osixia-atoll")
	if err := checkPAM(tree); err == nil || !strings.Contains(err.Error(), "polkit-1") {
		t.Fatalf("missing services passed: %v", err)
	}
	steps, err := pamCopySteps(tree)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, s := range steps {
		lines = append(lines, strings.Join(s, " "))
	}
	want := []string{
		"cp -T --no-preserve=ownership " + tree + "/usr/lib/pam.d/polkit-1 " + tree + "/etc/pam.d/polkit-1",
		"cp -T --no-preserve=ownership " + tree + "/usr/lib/pam.d/systemd-user " + tree + "/etc/pam.d/systemd-user",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("steps:\n%s", strings.Join(lines, "\n"))
	}
	writePAM(t, tree, pamEtc, "polkit-1")
	writePAM(t, tree, pamEtc, "systemd-user")
	if err := checkPAM(tree); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(tree, pamEtc, "osixia-atoll")); err != nil {
		t.Fatal(err)
	}
	if err := checkPAM(tree); err == nil {
		t.Fatal("passed without the service of the sessions")
	}
}

// Without /usr/lib/pam.d, nothing to copy; systemd-user is still needed.
func TestPAMNoVendor(t *testing.T) {
	tree := t.TempDir()
	writePAM(t, tree, pamEtc, "osixia-atoll")
	if steps, err := pamCopySteps(tree); err != nil || len(steps) != 0 {
		t.Fatalf("steps %v, %v", steps, err)
	}
	if err := checkPAM(tree); err == nil {
		t.Fatal("passed without systemd-user")
	}
}
