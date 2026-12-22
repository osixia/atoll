package mdmjournal

import (
	"path/filepath"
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
		{Record{Kind: "admin-key-registered"},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_Admin{Admin: &mdmreportv1.AdminOperation{Kind: mdmreportv1.AdminKind_ADMIN_KIND_KEY_REGISTERED}}}},
		// Read back from the queue, the imputation is checked again.
		{Record{Kind: "admin-tpm-unlocked", Fields: map[string]string{"session": "p1", "key": "0123456789abcdef"}},
			&mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_Admin{Admin: &mdmreportv1.AdminOperation{Kind: mdmreportv1.AdminKind_ADMIN_KIND_TPM_UNLOCKED, Session: "p1", AdminKey: "0123456789abcdef"}}}},
		{Record{Kind: "policy-computer-changed", Fields: map[string]string{"session": "Lucie", "key": "0123"}},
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

// Give gives the events of the records waiting, counts every record for
// Taken, those not given too, and the records dropped.
func TestGive(t *testing.T) {
	q := NewQueue(filepath.Join(t.TempDir(), "mdm-journal.json"), 1)
	q.Read(&Record{Kind: "file-send-made-safe"}, "s=a;i=1")
	q.Read(&Record{Kind: "admin-mode-opened"}, "s=a;i=2")
	events, n, dropped := q.Give()
	if len(events) != 1 || events[0].GetAdmin() == nil || n != 2 || dropped != 1 {
		t.Fatalf("%v %d %d", events, n, dropped)
	}
	q.Taken(n, dropped)
	if events, n, dropped = q.Give(); len(events) != 0 || n != 0 || dropped != 0 {
		t.Fatalf("%v %d %d", events, n, dropped)
	}
}
