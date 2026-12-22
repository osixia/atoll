package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/contracts/systemaudit"
)

const testVerificationKey = "0a1b2c-3d4e5f-60718a-9bacbd/1c8e2f0-35a4e900"

// fakeJournal is a secure journal over temporary directories, whose units
// write and remove the sealing key as journalctl and rm would.
func fakeJournal(t *testing.T) (*secureJournal, *bool, *bool, *[]string) {
	t.Helper()
	root := t.TempDir()
	id := strings.Repeat("ab", 16)
	if err := os.MkdirAll(filepath.Join(root, "journal", id), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "machine-id"), []byte(id+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	on, managed := new(bool), new(bool)
	var units []string
	j := &secureJournal{on: func() bool { return *on }, managed: func() bool { return *managed }, dir: filepath.Join(root, "agent"),
		journal: filepath.Join(root, "journal"), machineID: filepath.Join(root, "machine-id"), agentExe: "/nowhere",
		auditMarker: filepath.Join(root, "agent", "secure-journal-audit"), start: func(context.Context, string) error { return nil }}
	fss := filepath.Join(root, "journal", id, "fss")
	j.run = func(_ context.Context, unit string, argv ...string) ([]byte, error) {
		units = append(units, unit)
		switch {
		case slices.Contains(argv, "--setup-keys"):
			return []byte(testVerificationKey + "\n"), os.WriteFile(fss, []byte("sealing"), 0o600)
		case argv[0] == "/usr/bin/rm":
			return nil, os.Remove(argv[len(argv)-1])
		}
		return nil, nil
	}
	return j, on, managed, &units
}

func TestSecureJournalAdministrator(t *testing.T) {
	j, on, _, units := fakeJournal(t)
	ctx := context.Background()
	j.apply(ctx)
	if len(*units) != 0 {
		t.Fatalf("off: %v", *units)
	}
	*on = true
	j.apply(ctx)
	if !slices.Equal(*units, []string{"osixia-atoll-journal-seal", "osixia-atoll-journal-rotate"}) {
		t.Fatalf("sealed: %v", *units)
	}
	// Without an MDM, the administrator alone takes it, once.
	if _, ok := j.takeKey(true); ok {
		t.Fatal("given to an MDM that does not manage the computer")
	}
	key, ok := j.takeKey(false)
	if !ok || key != testVerificationKey {
		t.Fatalf("%q %v", key, ok)
	}
	if _, ok := j.takeKey(false); ok {
		t.Fatal("given twice")
	}
	// Given, a new start keeps the sealing.
	*units = nil
	j.apply(ctx)
	if len(*units) != 0 {
		t.Fatalf("sealed again: %v", *units)
	}
	// The key never on the disk of osixia-atoll-agent.
	entries, _ := os.ReadDir(j.dir)
	for _, e := range entries {
		data, _ := os.ReadFile(filepath.Join(j.dir, e.Name()))
		if strings.Contains(string(data), "3d4e5f") {
			t.Fatalf("key in %s", e.Name())
		}
	}
	*on = false
	j.apply(ctx)
	if !slices.Equal(*units, []string{"osixia-atoll-journal-unseal", "osixia-atoll-journal-rotate"}) {
		t.Fatalf("off: %v", *units)
	}
	if path, _ := j.sealingKey(); fileThere(path) || fileThere(filepath.Join(j.dir, secureJournalState)) {
		t.Fatal("sealing left")
	}
}

// A key lost before it was given (a restart) seals again with a new one.
func TestSecureJournalKeyLost(t *testing.T) {
	j, on, _, units := fakeJournal(t)
	*on = true
	j.apply(context.Background())
	j.key = ""
	*units = nil
	j.apply(context.Background())
	if len(*units) == 0 || (*units)[0] != "osixia-atoll-journal-seal" || j.key == "" {
		t.Fatalf("%v", *units)
	}
}

// journalctl that fails, or writes anything but a key, leaves no key.
func TestSecureJournalSealFails(t *testing.T) {
	j, on, _, _ := fakeJournal(t)
	*on = true
	for _, run := range []func(context.Context, string, ...string) ([]byte, error){
		func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("failed") },
		func(context.Context, string, ...string) ([]byte, error) {
			return []byte("New keys have been generated"), nil
		},
	} {
		j.run = run
		if err := j.seal(context.Background(), true); err == nil || j.key != "" {
			t.Fatalf("%v %q", err, j.key)
		}
	}
}

// With an MDM, the key goes to it alone, and the copy runs while the
// option is on; off, its queue is removed.
func TestSecureJournalMDM(t *testing.T) {
	j, on, managed, _ := fakeJournal(t)
	// Never the journal of the computer of the test.
	journalctl := mdmjournal.Journalctl
	mdmjournal.Journalctl = "/nonexistent"
	t.Cleanup(func() { mdmjournal.Journalctl = journalctl })
	*on, *managed = true, true
	j.apply(context.Background())
	if j.copying == nil {
		t.Fatal("copy not started")
	}
	if _, ok := j.takeKey(false); ok {
		t.Fatal("given to the administrator of a managed computer")
	}
	if key, ok := j.takeKey(true); !ok || key != testVerificationKey {
		t.Fatal("not given to the MDM")
	}
	queue := filepath.Join(j.dir, mdmJournalFile)
	if err := os.WriteFile(queue, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	*on = false
	j.apply(context.Background())
	if j.copying != nil || fileThere(queue) {
		t.Fatal("copy left")
	}
}

// auditd runs while the option is on, from the start of the computer by
// its marker; off, stopped and its rules removed, once; a failure tried
// again at the next change, never leaving it on without its marker.
func TestSecureJournalAudit(t *testing.T) {
	j, on, _, _ := fakeJournal(t)
	var starts []string
	var fail error
	j.start = func(_ context.Context, unit string) error {
		starts = append(starts, unit)
		return fail
	}
	ctx := context.Background()
	j.apply(ctx)
	if len(starts) != 0 || fileThere(j.auditMarker) {
		t.Fatalf("off: %v", starts)
	}
	*on = true
	j.apply(ctx)
	if !slices.Equal(starts, []string{systemaudit.Unit}) || !fileThere(j.auditMarker) {
		t.Fatalf("on: %v", starts)
	}
	if info, err := os.Stat(j.auditMarker); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("marker: %v %v", info, err)
	}
	*on, starts, fail = false, nil, errors.New("failed")
	j.apply(ctx)
	if !slices.Equal(starts, []string{systemaudit.OffUnit}) || !fileThere(j.auditMarker) {
		t.Fatalf("off, failed: %v", starts)
	}
	starts, fail = nil, nil
	j.apply(ctx)
	j.apply(ctx)
	if !slices.Equal(starts, []string{systemaudit.OffUnit}) || fileThere(j.auditMarker) {
		t.Fatalf("off: %v", starts)
	}
}

func fileThere(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
