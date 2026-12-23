package diskerase

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// fakePPI is a folder in place of that of the kernel; an empty content
// leaves the file out.
func fakePPI(t *testing.T, operations, transition, request string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{"tcg_operations": operations, "transition_action": transition, "request": request} {
		if content == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const (
	otherOperations = "0 4: User not required\n1 4: User not required\n"
	confirmed       = otherOperations + "5 3: User required\n14 4: User not required\n50 4: User not required\n"
	restart         = "2: Reboot\n"
)

func TestAskClear(t *testing.T) {
	for name, c := range map[string]struct {
		operations, transition string
		want                   Asked
	}{
		"confirmed, restart":    {confirmed, restart, Asked{Restart: true, Confirm: true}},
		"unconfirmed, restart":  {otherOperations + "5 4: User not required\n", restart, Asked{Restart: true}},
		"confirmed, turned off": {confirmed, "1: Shutdown\n", Asked{Confirm: true}},
		"confirmed, no action":  {confirmed, "0: None\n", Asked{Confirm: true}},
	} {
		dir := fakePPI(t, c.operations, c.transition, "0\n")
		got, err := AskClear(dir)
		if err != nil || got != c.want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "request")); string(b) != "5\n" {
			t.Errorf("%s: request %q", name, b)
		}
	}
}

// Nothing is written where the firmware does not announce the request, or
// where how to carry it on is not known.
func TestAskClearNotOffered(t *testing.T) {
	for name, c := range map[string][2]string{
		"blocked":            {otherOperations + "5 2: Blocked for OS by system firmware\n", restart},
		"firmware only":      {otherOperations + "5 1: BIOS only\n", restart},
		"not implemented":    {otherOperations + "5 0: Not implemented\n", restart},
		"not listed":         {otherOperations + "50 4: User not required\n15 4: User not required\n", restart},
		"listed twice":       {confirmed + "5 4: User not required\n", restart},
		"unreadable":         {"5 4\n", restart},
		"no operations":      {"", restart},
		"no transition":      {confirmed, ""},
		"system transition":  {confirmed, "3: OS Vendor-specific\n"},
		"unknown transition": {confirmed, "7: Error\n"},
	} {
		dir := fakePPI(t, c[0], c[1], "0\n")
		if got, err := AskClear(dir); !errors.Is(err, ErrNotOffered) || got != (Asked{}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "request")); string(b) != "0\n" {
			t.Errorf("%s: request %q", name, b)
		}
	}
	if _, err := AskClear(filepath.Join(t.TempDir(), "ppi")); !errors.Is(err, ErrNotOffered) || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no interface: %v", err)
	}
}

func TestAskClearFailed(t *testing.T) {
	// The file of the request absent: none is made.
	dir := fakePPI(t, confirmed, restart, "")
	if got, err := AskClear(dir); err == nil || got != (Asked{}) {
		t.Errorf("absent: %+v, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "request")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("absent: made, %v", err)
	}
	// The write refused, then a request that is not kept.
	for name, device := range map[string]string{"refused": "/dev/full", "not kept": "/dev/null"} {
		dir := fakePPI(t, confirmed, restart, "")
		if err := os.Symlink(device, filepath.Join(dir, "request")); err != nil {
			t.Fatal(err)
		}
		if got, err := AskClear(dir); err == nil || got != (Asked{}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	// Another one read back, "53": taken back, by "0" at the same place.
	dir = fakePPI(t, confirmed, restart, "23\n")
	if got, err := AskClear(dir); err == nil || got != (Asked{}) {
		t.Errorf("another: %+v, %v", got, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "request")); string(b) != "03\n" {
		t.Errorf("another: left at %q", b)
	}
}
