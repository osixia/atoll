package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The failures in a row are counted, kept by a stop, put back to zero by a
// renewal that ends, and said from diskKeyFailing on.
func TestDiskKeyFailures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "failures")
	s := diskSeal{failures: path}
	d := &diskKeyRenewal{percent: -1, failures: path}
	c := newChanges()
	call := withDiskKey(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, true, d)
	failing := func() bool {
		d.readFailing(c)
		return call(context.Background(), &agentv1.Request{}).DiskKeyFailing
	}
	for i := 1; i < diskKeyFailing; i++ {
		s.noteAttempt(true, false)
		if readFailures(path) != i || failing() {
			t.Fatalf("%d failures: %d, said %t", i, readFailures(path), failing())
		}
	}
	s.noteAttempt(false, true)
	if readFailures(path) != diskKeyFailing-1 {
		t.Fatal("a stop changed the count")
	}
	s.noteAttempt(true, false)
	if !failing() {
		t.Fatal("not said")
	}
	s.noteAttempt(false, false)
	if _, err := os.Stat(path); !os.IsNotExist(err) || failing() {
		t.Fatal("not put back to zero")
	}
	os.WriteFile(path, []byte("99"), 0o644)
	s.noteAttempt(true, false)
	if readFailures(path) != diskKeyFailuresMax {
		t.Fatalf("%d", readFailures(path))
	}
}

// The count is read strictly: anything but one or two digits in a regular
// file counts none.
func TestReadFailures(t *testing.T) {
	dir := t.TempDir()
	for content, want := range map[string]int{"3": 3, "12": 12, "": 0, "123": 0, "-1": 0, "3\n": 0, "a": 0, " 3": 0} {
		path := filepath.Join(dir, "failures")
		os.WriteFile(path, []byte(content), 0o644)
		if got := readFailures(path); got != want {
			t.Errorf("%q: %d, not %d", content, got, want)
		}
	}
	link := filepath.Join(dir, "link")
	os.Symlink(filepath.Join(dir, "failures"), link)
	os.WriteFile(filepath.Join(dir, "failures"), []byte("5"), 0o644)
	if readFailures(link) != 0 {
		t.Error("a link followed")
	}
	if readFailures(filepath.Join(dir, "none")) != 0 {
		t.Error("none counted")
	}
}

// A reencryption that fails counts one; the next, which ends, puts the
// count back to zero.
func TestRenewDiskKeysCountsFailures(t *testing.T) {
	s, f := sealFixture(t, 1, "db-list")
	s.failures = filepath.Join(t.TempDir(), "failures")
	sealDisks(context.Background(), s)
	f.cut = "cryptsetup reencrypt"
	renewDiskKeys(context.Background(), s)
	if readFailures(s.failures) != 1 || f.key == "renewed" {
		t.Fatalf("%d %q", readFailures(s.failures), f.ran)
	}
	f.cut = ""
	renewDiskKeys(context.Background(), s)
	if _, err := os.Stat(s.failures); !os.IsNotExist(err) || f.key != "renewed" {
		t.Fatalf("%v %q", err, f.ran)
	}
}

// A renewal that the sealing cannot start counts one failure per start,
// its directory made when the renewal never ran; a renewal started is
// left to count itself, and one that ends puts the count back to zero.
func TestSealDisksCountsARenewalNotStarted(t *testing.T) {
	for _, cut := range []string{
		"systemd-cryptenroll --wipe-slot=1",
		"systemctl --no-block start " + diskKeyUnit,
	} {
		s, f := sealFixture(t, 1, "db-list")
		s.failures = filepath.Join(t.TempDir(), "disk-key", "failures")
		f.cut = cut
		sealDisks(context.Background(), s)
		sealDisks(context.Background(), s)
		if n := readFailures(s.failures); n != 2 {
			t.Fatalf("%s: %d failures", cut, n)
		}
		f.cut = ""
		sealDisks(context.Background(), s)
		if n := readFailures(s.failures); n != 2 {
			t.Fatalf("%s: a renewal started counted %d", cut, n)
		}
		renewDiskKeys(context.Background(), s)
		if _, err := os.Stat(s.failures); !os.IsNotExist(err) || f.key != "renewed" {
			t.Fatalf("%s: %v %q", cut, err, f.ran)
		}
		// Renewed, the next starts count nothing.
		sealDisks(context.Background(), s)
		if _, err := os.Stat(s.failures); !os.IsNotExist(err) {
			t.Fatalf("%s: counted once renewed", cut)
		}
	}
}

// Secure Boot not under the product's keys, the lock stays provisional,
// said apart: no failure of the renewal.
func TestSealDisksCountsNothingWithoutTheProductKeys(t *testing.T) {
	s, _ := sealFixture(t, 0, "db-list")
	s.failures = filepath.Join(t.TempDir(), "failures")
	sealDisks(context.Background(), s)
	if _, err := os.Stat(s.failures); !os.IsNotExist(err) {
		t.Fatal("counted")
	}
}

// A panic of the renewal never puts the count back to zero, and goes on.
func TestRenewDiskKeysPanicKeepsTheCount(t *testing.T) {
	s, _ := sealFixture(t, 1, "db-list")
	s.failures = filepath.Join(t.TempDir(), "failures")
	sealDisks(context.Background(), s)
	writeFailures(s.failures, 2)
	s.run = func(context.Context, []byte, string, ...string) ([]byte, error) { panic("broken") }
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic stopped")
			}
		}()
		renewDiskKeys(context.Background(), s)
	}()
	if n := readFailures(s.failures); n != 2 {
		t.Fatalf("%d failures", n)
	}
}

// After the service, only an end the renewal could not count adds one: a
// success or a stop never.
func TestNoteServiceEnd(t *testing.T) {
	s := diskSeal{failures: filepath.Join(t.TempDir(), "failures")}
	for _, end := range [][3]string{
		{"", "", ""}, {"success", "exited", "0"}, {"success", "killed", "TERM"},
		{"timeout", "killed", "KILL"}, {"exit code", "exited", "1"}, {"exit-code\n", "exited", "1"},
	} {
		s.noteServiceEnd(end[0], end[1], end[2])
		if _, err := os.Stat(s.failures); !os.IsNotExist(err) {
			t.Fatalf("%q counted", end)
		}
	}
	for i, end := range [][3]string{
		{"exit-code", "exited", "203"}, {"exit-code", "exited", "2"}, {"signal", "killed", "KILL"},
		{"core-dump", "dumped", "SEGV"}, {"resources", "", ""}, {"oom-kill", "killed", "KILL"},
	} {
		s.noteServiceEnd(end[0], end[1], end[2])
		if n := readFailures(s.failures); n != i+1 {
			t.Fatalf("%q: %d failures", end, n)
		}
	}
}
