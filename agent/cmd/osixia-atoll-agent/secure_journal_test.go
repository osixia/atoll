package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/systemaudit"
	"google.golang.org/protobuf/proto"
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
	if j.journalKeyToSend() != nil {
		t.Fatal("given to an MDM that does not manage the computer")
	}
	key, ok := j.takeKey(context.Background())
	if !ok || key != testVerificationKey {
		t.Fatalf("%q %v", key, ok)
	}
	if _, ok := j.takeKey(context.Background()); ok {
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
	if _, ok := j.takeKey(context.Background()); ok {
		t.Fatal("given to the administrator of a managed computer")
	}
	if key := j.journalKeyToSend(); key.GetKey() != testVerificationKey {
		t.Fatal("not given to the MDM")
	}
	if b, err := j.journalToSend(); b != nil || err != nil {
		t.Fatalf("empty: %v %v", b, err)
	}
	j.queue.Read(&mdmjournal.Record{Kind: "admin-mode-opened"}, "s=a;i=1")
	batch, err := j.journalToSend()
	if err != nil || len(batch.GetEntries()) != 1 {
		t.Fatalf("%v %v", batch, err)
	}
	received := &mdmreportv1.JournalReceived{Queue: batch.Queue, Through: batch.Through}
	if err := j.confirmJournal(received); err != nil {
		t.Fatal(err)
	}
	if b, err := j.journalToSend(); b != nil || err != nil {
		t.Fatalf("confirmed: %v %v", b, err)
	}
	// Off, nothing leaves, even before apply.
	j.queue.Read(&mdmjournal.Record{Kind: "admin-mode-opened"}, "s=a;i=2")
	*on = false
	if b, err := j.journalToSend(); b != nil || err != nil {
		t.Fatalf("off: %v %v", b, err)
	}
	*on = true
	queue := filepath.Join(j.dir, mdmJournalFile)
	if err := os.WriteFile(queue, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	*on = false
	j.apply(context.Background())
	if j.copying != nil || fileThere(queue) {
		t.Fatal("copy left")
	}
	// A late answer does not write the queue again.
	if err := j.confirmJournal(received); err != nil || fileThere(queue) {
		t.Fatalf("queue back: %v", err)
	}
}

// The key stays to give until the MDM confirms it: an exchange that fails,
// the answer for another key or a note not written do not lose it. Then
// never again, and the sealing stays.
func TestSecureJournalKeyConfirmed(t *testing.T) {
	j, on, managed, units := fakeJournal(t)
	ctx := context.Background()
	*on, *managed = true, true
	if err := j.seal(ctx, true); err != nil {
		t.Fatal(err)
	}
	replaced := j.journalKeyToSend()
	if again := j.journalKeyToSend(); again.GetKey() != testVerificationKey || !proto.Equal(again, replaced) || j.keyGiven() {
		t.Fatalf("lost with the exchange: %v", again)
	}
	// A restart before the answer seals again: the late answer for the key
	// replaced does not confirm the new one.
	j.key = ""
	if err := j.seal(ctx, true); err != nil {
		t.Fatal(err)
	}
	for _, id := range [][]byte{nil, replaced.Id} {
		if err := j.confirmJournalKey(&mdmreportv1.JournalKeyReceived{Id: id}); err != nil || j.keyGiven() || j.journalKeyToSend() == nil {
			t.Fatalf("confirmed by %x: %v", id, err)
		}
	}
	received := &mdmreportv1.JournalKeyReceived{Id: j.journalKeyToSend().Id}
	dir := j.dir
	j.dir = filepath.Join(j.machineID, "not-a-directory")
	if err := j.confirmJournalKey(received); err == nil || j.journalKeyToSend() == nil {
		t.Fatalf("not noted, lost: %v", err)
	}
	j.dir = dir
	if err := j.confirmJournalKey(received); err != nil || !j.keyGiven() || j.journalKeyToSend() != nil || j.key != "" {
		t.Fatalf("not confirmed: %v", err)
	}
	*units = nil
	if err := j.seal(ctx, true); err != nil || len(*units) != 0 {
		t.Fatalf("sealed again: %v %v", *units, err)
	}
	if err := j.confirmJournalKey(received); err != nil {
		t.Fatal(err)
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

// The administrator asks the key of their computer: refused with their mode
// closed, locked, or with an MDM; given once, in that response alone.
func TestTakeJournalKey(t *testing.T) {
	j, on, managed, _ := fakeJournal(t)
	told := 0
	j.changed = func() { told++ }
	a, err := admin.Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	l := newStationLock(nil, nil, nil)
	l.after = (&fakeTimers{}).after
	call := withStationLock(withAdmin(withSecureJournal(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, j), a), l, changeVault(t))
	ctx := context.Background()
	take := func() *agentv1.Response {
		t.Helper()
		r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_TAKE_JOURNAL_KEY})
		if (r.JournalKey == "") == (r.Error == "") {
			t.Fatalf("neither a key nor an error, or both: %v", r)
		}
		return r
	}
	waiting := func() bool {
		t.Helper()
		r := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
		if r.JournalKey != "" {
			t.Fatal("the key in another response")
		}
		return r.JournalKeyWaiting
	}
	if r := take(); r.Error != errNoJournalKey.Error() || waiting() {
		t.Fatalf("off: %v", r)
	}
	*on = true
	j.apply(ctx)
	if !waiting() || told != 1 {
		t.Fatalf("not said waiting, told %d", told)
	}
	*managed = true
	if r := take(); r.Error != errNoJournalKey.Error() || waiting() {
		t.Fatalf("with an MDM: %v", r)
	}
	*managed = false
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_ADMIN_CODE, AdminCode: "une phrase assez longue"})
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_LOCK})
	if r := take(); r.Error != errReserved.Error() {
		t.Fatalf("mode closed: %v", r)
	}
	call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ADMIN_UNLOCK, AdminCode: "une phrase assez longue"})
	l.Lock()
	if r := take(); r.Error != errStationLocked.Error() {
		t.Fatalf("locked: %v", r)
	}
	if err := l.Unlock(ctx, changeVault(t), "right secret"); err != nil {
		t.Fatal(err)
	}
	// Asked by an interface that left: kept.
	gone, leave := context.WithCancel(ctx)
	leave()
	if r := call(gone, &agentv1.Request{Action: agentv1.Action_ACTION_TAKE_JOURNAL_KEY}); r.JournalKey != "" || !waiting() {
		t.Fatalf("given to nobody: %v", r)
	}
	if r := take(); r.JournalKey != testVerificationKey || r.JournalKeyWaiting || waiting() || told != 2 {
		t.Fatalf("not given: %v, told %d", r.Error, told)
	}
	if r := take(); r.Error != errNoJournalKey.Error() {
		t.Fatalf("given twice: %v", r)
	}
}
