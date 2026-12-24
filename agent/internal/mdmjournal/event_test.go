package mdmjournal

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"google.golang.org/protobuf/proto"
)

// Each kind the queue keeps is given as the event of its kind; the sends
// made safe are not given.
func TestEvent(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	for _, c := range []struct {
		record Record
		want   *mdmreportv1.AuditEvent
	}{
		{Record{Time: 1_800_000_000_123_456, Kind: "policy-person-changed"},
			&mdmreportv1.AuditEvent{TimeUnix: 1_800_000_000, Event: &mdmreportv1.AuditEvent_PolicyChange{PolicyChange: &mdmreportv1.PolicyChange{Document: mdmreportv1.DocumentKind_DOCUMENT_KIND_PERSON}}}},
		{Record{Kind: "admin-mode-opened"},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_Admin{Admin: &mdmreportv1.AdminOperation{Kind: mdmreportv1.AdminKind_ADMIN_KIND_MODE_OPENED}}}},
		// Read back from the queue, the imputation is checked again.
		{Record{Kind: "admin-tpm-unlocked", Fields: map[string]string{"session": "p1"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_Admin{Admin: &mdmreportv1.AdminOperation{Kind: mdmreportv1.AdminKind_ADMIN_KIND_TPM_UNLOCKED, Session: "p1"}}}},
		{Record{Kind: "policy-computer-changed", Fields: map[string]string{"session": "Lucie"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_PolicyChange{PolicyChange: &mdmreportv1.PolicyChange{Document: mdmreportv1.DocumentKind_DOCUMENT_KIND_COMPUTER}}}},
		{Record{Kind: "file-send", Fields: map[string]string{"source": "travail", "destination": "internet", "offer": "3", "files": "2", "total_bytes": "10", "reported_bytes": "4", "outcome": "OUTCOME_SOURCE_CANCELED"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_FileSend{FileSend: &mdmreportv1.FileSend{Offer: 3, Files: 2, Bytes: 10, Outcome: mdmreportv1.SendOutcome_SEND_OUTCOME_CANCELLED}}}},
		{Record{Kind: "file-send", Fields: map[string]string{"offer": "4", "outcome": "NOT_STARTED", "reason": "rules"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_FileSend{FileSend: &mdmreportv1.FileSend{Offer: 4, Outcome: mdmreportv1.SendOutcome_SEND_OUTCOME_REFUSED}}}},
		{Record{Kind: "file-send-file-interrupted", Fields: map[string]string{"offer": "3", "bytes": "10", "name": "avis 2026.pdf"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_FileSent{FileSent: &mdmreportv1.FileSent{Offer: 3, Bytes: 10, Name: "avis 2026.pdf", Interrupted: true}}}},
		// A name with a folder, read back from the file, is left out.
		{Record{Kind: "file-send-file", Fields: map[string]string{"offer": "3", "name": "Documents/Impots"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_FileSent{FileSent: &mdmreportv1.FileSent{Offer: 3}}}},
		{Record{Kind: "clipboard-send", Fields: map[string]string{"kind": "text", "bytes": "12", "sha256": sha, "outcome": "SENT"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_ClipboardSend{ClipboardSend: &mdmreportv1.ClipboardSend{Kind: mdmreportv1.ClipboardKind_CLIPBOARD_KIND_TEXT, Bytes: 12, Sha256: sha, Outcome: mdmreportv1.SendOutcome_SEND_OUTCOME_SENT}}}},
		{Record{Kind: "clipboard-send", Fields: map[string]string{"kind": "link", "host": "example.org", "sha256": sha, "outcome": "FAILED"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_ClipboardSend{ClipboardSend: &mdmreportv1.ClipboardSend{Kind: mdmreportv1.ClipboardKind_CLIPBOARD_KIND_LINK, Host: "example.org", Outcome: mdmreportv1.SendOutcome_SEND_OUTCOME_FAILED}}}},
		{Record{Kind: "clipboard-send", Fields: map[string]string{"kind": "link", "host": "example.org/chemin"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_ClipboardSend{ClipboardSend: &mdmreportv1.ClipboardSend{Kind: mdmreportv1.ClipboardKind_CLIPBOARD_KIND_LINK}}}},
		{Record{Kind: "system-vm", Fields: map[string]string{"vm": "usbvm", "state": "up"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_Failure{Failure: &mdmreportv1.Failure{Kind: mdmreportv1.FailureKind_FAILURE_KIND_SYSTEM_VM_UP, Vm: mdmreportv1.SystemVm_SYSTEM_VM_USB}}}},
		{Record{Kind: "service-failed", Fields: map[string]string{"unit": "run-media-Documents-Impots.mount"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_Failure{Failure: &mdmreportv1.Failure{Kind: mdmreportv1.FailureKind_FAILURE_KIND_SERVICE_FAILED, Unit: "other"}}}},
		{Record{Kind: "kernel-error", Fields: map[string]string{"priority": "3", "subsystem": "pci"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_Failure{Failure: &mdmreportv1.Failure{Kind: mdmreportv1.FailureKind_FAILURE_KIND_KERNEL_ERROR, Priority: 3, Subsystem: "pci"}}}},
		{Record{Kind: "device", Fields: map[string]string{"bus": "usb", "kind": "unknown", "serial": "Wifi Maison", "decision": "refused"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_Device{Device: &mdmreportv1.DeviceDecision{Bus: mdmreportv1.DeviceBus_DEVICE_BUS_USB, Kind: mdmreportv1.DeviceKind_DEVICE_KIND_UNKNOWN, Decision: mdmreportv1.Decision_DECISION_REFUSED}}}},
	} {
		got, ok := Event(c.record)
		if !ok || !proto.Equal(got, c.want) {
			t.Errorf("%+v: %v %v", c.record, ok, got)
		}
	}
	for _, r := range []Record{
		{Kind: "file-send-made-safe", Fields: map[string]string{"offer": "3", "imposed": "true"}},
		{Kind: "system-vm", Fields: map[string]string{"vm": "other", "state": "down"}},
		{Kind: "device", Fields: map[string]string{"bus": "usb", "decision": "removed"}},
		{Kind: "unknown"},
	} {
		if e, ok := Event(r); ok {
			t.Errorf("%+v: given %v", r, e)
		}
	}
}

// kept is the numbers of the records waiting.
func kept(q *Queue) []uint64 {
	records, _ := q.Waiting()
	numbers := make([]uint64, 0, len(records))
	for _, r := range records {
		numbers = append(numbers, r.Number)
	}
	return numbers
}

// Give gives the records waiting, the same again until Taken, a kind not
// given covered without an entry, then those that came after.
func TestGive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mdm-journal.json")
	q := NewQueue(path, 1)
	if b, err := q.Give(); b != nil || err != nil {
		t.Fatalf("empty: %v %v", b, err)
	}
	q.Read(&Record{Kind: "admin-mode-opened"}, "s=a;i=1")
	q.Read(&Record{Kind: "file-send-made-safe"}, "s=a;i=2")
	first, err := q.Give()
	if err != nil || len(first.Entries) != 1 || first.Entries[0].GetAdmin() == nil || first.Entries[0].Number != 1 || first.Through != 2 || first.Lost != 1 || len(first.Queue) != 16 {
		t.Fatalf("%v %v", first, err)
	}
	// The answer lost, osixia-atoll-agent started again: the numbers given
	// name the same records, and nothing is confirmed that this start did
	// not give.
	if q, err = OpenQueue(path); err != nil {
		t.Fatal(err)
	}
	if q.Taken(first.Queue, first.Through) == nil || len(kept(q)) != 2 {
		t.Fatal("taken before given")
	}
	if again, err := q.Give(); err != nil || !proto.Equal(again, first) {
		t.Fatalf("%v %v", again, err)
	}
	q.Read(&Record{Kind: "admin-code-set"}, "s=a;i=3")
	for name, taken := range map[string]error{
		"another queue": q.Taken(make([]byte, 16), first.Through),
		"no queue":      q.Taken(nil, first.Through),
		"zero":          q.Taken(first.Queue, 0),
		"not given":     q.Taken(first.Queue, 3),
	} {
		if taken == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if len(kept(q)) != 3 {
		t.Fatalf("%v", kept(q))
	}
	// Twice the same answer removes once, written at once.
	for range 2 {
		if err := q.Taken(first.Queue, first.Through); err != nil {
			t.Fatal(err)
		}
	}
	if q, err = OpenQueue(path); err != nil || !slices.Equal(kept(q), []uint64{3}) {
		t.Fatalf("%v %v", kept(q), err)
	}
	if b, err := q.Give(); err != nil || len(b.Entries) != 1 || b.Entries[0].Number != 3 || b.Through != 3 || b.Lost != 1 {
		t.Fatalf("%v %v", b, err)
	}
}

// Records given then dropped, the queue full, before the answer: it removes
// those given alone, never one that came after.
func TestTakenAfterDrop(t *testing.T) {
	q := NewQueue(filepath.Join(t.TempDir(), "mdm-journal.json"), 0)
	q.max = 3
	read := func(n int) {
		for range n {
			q.Read(&Record{Kind: "admin-mode-opened"}, "s=a;i=1")
		}
	}
	read(3)
	b, err := q.Give()
	if err != nil {
		t.Fatal(err)
	}
	read(2)
	if err := q.Taken(b.Queue, b.Through); err != nil || !slices.Equal(kept(q), []uint64{4, 5}) {
		t.Fatalf("%v %v", kept(q), err)
	}
	if b, err = q.Give(); err != nil || b.Lost != 2 || b.Through != 5 {
		t.Fatalf("%v %v", b, err)
	}
}

// A long queue goes in batches of MaxBatch.
func TestGiveBatches(t *testing.T) {
	q := NewQueue(filepath.Join(t.TempDir(), "mdm-journal.json"), 0)
	for range MaxBatch + 1 {
		q.Read(&Record{Kind: "admin-mode-opened"}, "s=a;i=1")
	}
	for _, want := range []int{MaxBatch, 1} {
		b, err := q.Give()
		if err != nil || len(b.Entries) != want {
			t.Fatalf("%d entries, %v", len(b.GetEntries()), err)
		}
		if err := q.Taken(b.Queue, b.Through); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := q.Give(); b != nil || err != nil {
		t.Fatalf("%v %v", b, err)
	}
}

// A queue that cannot be written gives nothing: its numbers could name
// other records after a stop.
func TestGiveNotWritten(t *testing.T) {
	q := NewQueue(filepath.Join(t.TempDir(), "missing", "mdm-journal.json"), 0)
	q.Read(&Record{Kind: "admin-mode-opened"}, "s=a;i=1")
	if b, err := q.Give(); b != nil || err == nil {
		t.Fatalf("%v %v", b, err)
	}
}

// failSync makes the sync of the directory fail until the function given
// back is called.
func failSync(t *testing.T) func() {
	t.Helper()
	before := syncDir
	syncDir = func(string) error { return errors.New("failed") }
	restore := func() { syncDir = before }
	t.Cleanup(restore)
	return restore
}

// The directory not synced, a power cut could bring the queue before back:
// nothing is given, for a new queue, one replaced or one read back, and the
// queue is written again at the next try.
func TestGiveNotSynced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mdm-journal.json")
	read := func(q *Queue) *Queue {
		q.Read(&Record{Kind: "admin-mode-opened"}, "s=a;i=1")
		return q
	}
	refused := func(name string, q *Queue) {
		t.Helper()
		restore := failSync(t)
		for range 2 {
			if b, err := q.Give(); b != nil || err == nil {
				t.Fatalf("%s: %v %v", name, b, err)
			}
		}
		if q.Taken(q.state.ID, 1) == nil {
			t.Fatalf("%s: taken, not given", name)
		}
		restore()
		if b, err := q.Give(); err != nil || len(b.GetEntries()) == 0 {
			t.Fatalf("%s, synced: %v %v", name, b, err)
		}
	}
	created, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	refused("created", read(created))
	refused("changed", read(created))
	refused("replaced", read(NewQueue(path, 1)))
	// Stopped between the rename and the sync, nothing read since.
	back, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	refused("read back", back)
}

// A queue removed is removed durably, or said not to be; none, nothing.
func TestRemoveQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mdm-journal.json")
	for _, fails := range []bool{false, true} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if fails {
			failSync(t)
		}
		if err := RemoveQueue(path); (err != nil) != fails {
			t.Fatalf("%v", err)
		}
		if _, err := os.Lstat(path); err == nil {
			t.Fatal("left")
		}
	}
	if err := RemoveQueue(path); err != nil {
		t.Fatal(err)
	}
}
