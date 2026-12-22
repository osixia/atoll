package apparmor

import (
	"os"
	"path/filepath"
	"testing"
)

// A program starts without its profile only outside our ISO, AppArmor off;
// on, or on our ISO, it refuses (ARCHITECTURE.md 10).
func TestWaived(t *testing.T) {
	for name, c := range map[string]struct {
		enabled  string // "" for no module
		security bool
		label    bool
		iso      bool
		active   bool
		waived   bool
	}{
		"active":               {"Y\n", true, true, false, true, false},
		"active on our ISO":    {"Y\n", true, true, true, true, false},
		"apparmor=0":           {"N\n", true, false, false, false, true},
		"no module":            {"", false, false, false, false, true},
		"no interface":         {"Y\n", false, false, false, false, true},
		"off on our ISO":       {"N\n", false, false, true, false, false},
		"no module on our ISO": {"", false, false, true, false, false},
		"unexpected value":     {"y\n", true, false, false, false, true},
		"/sys hidden, labeled": {"", false, true, false, false, false},
	} {
		root := t.TempDir()
		if c.enabled != "" {
			write(t, filepath.Join(root, "sys/module/apparmor/parameters/enabled"), c.enabled)
		}
		if c.security {
			if err := os.MkdirAll(filepath.Join(root, "sys/kernel/security/apparmor"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if c.iso {
			write(t, filepath.Join(root, ISOMarker), "")
		}
		if c.label {
			write(t, filepath.Join(root, "proc/self/attr/apparmor/current"), "unconfined\n")
		}
		if got := active(root); got != c.active {
			t.Errorf("%s: active %v", name, got)
		}
		if got := waived(root); got != c.waived {
			t.Errorf("%s: waived %v", name, got)
		}
	}
}

// An unreadable marker still says our ISO.
func TestUnreadableMarker(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, filepath.Dir(ISOMarker))
	write(t, filepath.Join(root, ISOMarker), "")
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755)
	if !onISO(root) || waived(root) {
		t.Error("an unreadable marker taken for an added session")
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
