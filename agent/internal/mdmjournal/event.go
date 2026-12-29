package mdmjournal

import (
	"bytes"
	"strconv"
	"strings"

	"github.com/osixia/atoll/contracts/files"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/weburl"
)

// Give gives the MaxBatch oldest records waiting as the MDM is given them
// (Event), nil without any: a record of a kind the MDM is not given is
// covered by through without an entry. The queue is written first, so a
// number given never names another record after a stop; not written,
// nothing is given. Nothing is removed before Taken.
func (q *Queue) Give() (*mdmreportv1.JournalBatch, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	records := q.state.Records[:min(len(q.state.Records), MaxBatch)]
	if len(records) == 0 {
		return nil, nil
	}
	if err := q.flush(); err != nil {
		return nil, err
	}
	batch := &mdmreportv1.JournalBatch{Queue: bytes.Clone(q.state.ID), Through: records[len(records)-1].Number, Lost: q.state.Dropped}
	for _, r := range records {
		if e, ok := Event(r); ok {
			batch.Entries = append(batch.Entries, e)
		}
	}
	q.given = max(q.given, batch.Through)
	return batch, nil
}

var policyDocuments = map[string]mdmreportv1.DocumentKind{
	"policy-organization-changed": mdmreportv1.DocumentKind_DOCUMENT_KIND_ORGANIZATION,
	"policy-computer-changed":     mdmreportv1.DocumentKind_DOCUMENT_KIND_COMPUTER,
	"policy-person-changed":       mdmreportv1.DocumentKind_DOCUMENT_KIND_PERSON,
}

var adminKinds = map[string]mdmreportv1.AdminKind{
	"admin-mode-opened":                  mdmreportv1.AdminKind_ADMIN_KIND_MODE_OPENED,
	"admin-code-changed":                 mdmreportv1.AdminKind_ADMIN_KIND_CODE_CHANGED,
	"admin-recovery-authorized":          mdmreportv1.AdminKind_ADMIN_KIND_RECOVERY_AUTHORIZED,
	"admin-initial-code-used":            mdmreportv1.AdminKind_ADMIN_KIND_INITIAL_CODE_USED,
	"admin-code-set":                     mdmreportv1.AdminKind_ADMIN_KIND_CODE_SET,
	"admin-code-removed":                 mdmreportv1.AdminKind_ADMIN_KIND_CODE_REMOVED,
	"admin-tpm-unlocked":                 mdmreportv1.AdminKind_ADMIN_KIND_TPM_UNLOCKED,
	"admin-person-admitted":              mdmreportv1.AdminKind_ADMIN_KIND_PERSON_ADMITTED,
	"admin-code-drawn":                   mdmreportv1.AdminKind_ADMIN_KIND_CODE_DRAWN,
	"admin-code-replaced":                mdmreportv1.AdminKind_ADMIN_KIND_CODE_REPLACED,
	"computer-vpn-key-changed":           mdmreportv1.AdminKind_ADMIN_KIND_COMPUTER_VPN_KEY_CHANGED,
	"network-key-changed":                mdmreportv1.AdminKind_ADMIN_KIND_NETWORK_KEY_CHANGED,
	"network-certificate-installed":      mdmreportv1.AdminKind_ADMIN_KIND_NETWORK_CERTIFICATE_INSTALLED,
	"computer-vpn-certificate-installed": mdmreportv1.AdminKind_ADMIN_KIND_COMPUTER_VPN_CERTIFICATE_INSTALLED,
}

var systemVMs = map[string]mdmreportv1.SystemVm{
	"netvm": mdmreportv1.SystemVm_SYSTEM_VM_NETWORK,
	"fwvm":  mdmreportv1.SystemVm_SYSTEM_VM_FIREWALL,
	"vpnvm": mdmreportv1.SystemVm_SYSTEM_VM_VPN,
	"usbvm": mdmreportv1.SystemVm_SYSTEM_VM_USB,
	"btvm":  mdmreportv1.SystemVm_SYSTEM_VM_BLUETOOTH,
}

var deviceBuses = map[string]mdmreportv1.DeviceBus{
	"usb":       mdmreportv1.DeviceBus_DEVICE_BUS_USB,
	"bluetooth": mdmreportv1.DeviceBus_DEVICE_BUS_BLUETOOTH,
}

var deviceKindValues = map[string]mdmreportv1.DeviceKind{
	"storage":   mdmreportv1.DeviceKind_DEVICE_KIND_STORAGE,
	"smartcard": mdmreportv1.DeviceKind_DEVICE_KIND_SMARTCARD,
	"printer":   mdmreportv1.DeviceKind_DEVICE_KIND_PRINTER,
	"keyboard":  mdmreportv1.DeviceKind_DEVICE_KIND_KEYBOARD,
	"mouse":     mdmreportv1.DeviceKind_DEVICE_KIND_MOUSE,
	"network":   mdmreportv1.DeviceKind_DEVICE_KIND_NETWORK,
	"audio":     mdmreportv1.DeviceKind_DEVICE_KIND_AUDIO,
	"camera":    mdmreportv1.DeviceKind_DEVICE_KIND_CAMERA,
	"phone":     mdmreportv1.DeviceKind_DEVICE_KIND_PHONE,
	"computer":  mdmreportv1.DeviceKind_DEVICE_KIND_COMPUTER,
	"adapter":   mdmreportv1.DeviceKind_DEVICE_KIND_ADAPTER,
	"dock":      mdmreportv1.DeviceKind_DEVICE_KIND_DOCK,
	"ups":       mdmreportv1.DeviceKind_DEVICE_KIND_UPS,
	"other":     mdmreportv1.DeviceKind_DEVICE_KIND_OTHER,
	"unknown":   mdmreportv1.DeviceKind_DEVICE_KIND_UNKNOWN,
}

var deviceDecisionValues = map[string]mdmreportv1.Decision{
	DeviceUsed:    mdmreportv1.Decision_DECISION_USED,
	DeviceRefused: mdmreportv1.Decision_DECISION_REFUSED,
}

// Event gives r as the MDM is given it; false for a kind it is not given
// (the sends made safe, whose sends say the outcome). The fields are
// checked again, the queue being read back from its file: one out of its
// pattern is left out.
func Event(r Record) (*mdmreportv1.AuditEvent, bool) {
	e := &mdmreportv1.AuditEvent{Number: r.Number, TimeUnix: r.Time / 1_000_000}
	f := r.Fields
	number := func(key string) uint64 {
		n, _ := strconv.ParseUint(f[key], 10, 64)
		return n
	}
	offer := func() uint32 {
		n, _ := strconv.ParseUint(f["offer"], 10, 32)
		return uint32(n)
	}
	// checked gives the field key when it matches pattern, empty else.
	checked := func(key string, pattern interface{ MatchString(string) bool }) string {
		if pattern.MatchString(f[key]) {
			return f[key]
		}
		return ""
	}
	if document, ok := policyDocuments[r.Kind]; ok {
		e.Event = &mdmreportv1.AuditEvent_PolicyChange{PolicyChange: &mdmreportv1.PolicyChange{Document: document, Session: checked("session", personID)}}
		return e, true
	}
	if kind, ok := adminKinds[r.Kind]; ok {
		e.Event = &mdmreportv1.AuditEvent_Admin{Admin: &mdmreportv1.AdminOperation{Kind: kind,
			Session: checked("session", personID)}}
		return e, true
	}
	if securityEvent(e, r, checked) {
		return e, true
	}
	switch r.Kind {
	case "system-audit", "audit-config":
		a, ok := systemAuditEvent(r)
		if !ok {
			return nil, false
		}
		e.Event = &mdmreportv1.AuditEvent_SystemAudit{SystemAudit: a}
	case "file-send":
		e.Event = &mdmreportv1.AuditEvent_FileSend{FileSend: &mdmreportv1.FileSend{Offer: offer(),
			Files: uint32(min(number("files"), 1<<32-1)), Bytes: number("total_bytes"), Outcome: sendOutcome(f["outcome"])}}
	case "file-send-file", "file-send-file-interrupted":
		sent := &mdmreportv1.FileSent{Offer: offer(), Bytes: number("bytes"), Interrupted: r.Kind == "file-send-file-interrupted"}
		if files.CheckName(f["name"]) == nil {
			sent.Name = f["name"]
		}
		e.Event = &mdmreportv1.AuditEvent_FileSent{FileSent: sent}
	case "clipboard-send":
		c := &mdmreportv1.ClipboardSend{Outcome: sendOutcome(f["outcome"])}
		switch f["kind"] {
		case "text":
			c.Kind, c.Bytes = mdmreportv1.ClipboardKind_CLIPBOARD_KIND_TEXT, number("bytes")
			if sha256Hex.MatchString(f["sha256"]) {
				c.Sha256 = f["sha256"]
			}
		case "link":
			c.Kind = mdmreportv1.ClipboardKind_CLIPBOARD_KIND_LINK
			if h := f["host"]; h == "invalid" || h != "" && weburl.CheckHost(h) == nil {
				c.Host = h
			}
		}
		e.Event = &mdmreportv1.AuditEvent_ClipboardSend{ClipboardSend: c}
	case "system-vm":
		vm, known := systemVMs[f["vm"]]
		if !known {
			return nil, false
		}
		kind := mdmreportv1.FailureKind_FAILURE_KIND_SYSTEM_VM_DOWN
		switch f["state"] {
		case "up":
			kind = mdmreportv1.FailureKind_FAILURE_KIND_SYSTEM_VM_UP
		case "down":
		default:
			return nil, false
		}
		e.Event = &mdmreportv1.AuditEvent_Failure{Failure: &mdmreportv1.Failure{Kind: kind, Vm: vm}}
	case "service-failed", "program-crashed":
		kind := mdmreportv1.FailureKind_FAILURE_KIND_SERVICE_FAILED
		if r.Kind == "program-crashed" {
			kind = mdmreportv1.FailureKind_FAILURE_KIND_PROGRAM_CRASHED
		}
		e.Event = &mdmreportv1.AuditEvent_Failure{Failure: &mdmreportv1.Failure{Kind: kind, Unit: knownUnit(f["unit"])}}
	case "kernel-error":
		failure := &mdmreportv1.Failure{Kind: mdmreportv1.FailureKind_FAILURE_KIND_KERNEL_ERROR}
		if p := number("priority"); p <= 3 {
			failure.Priority = uint32(p)
		}
		if subsystem.MatchString(f["subsystem"]) {
			failure.Subsystem = f["subsystem"]
		}
		e.Event = &mdmreportv1.AuditEvent_Failure{Failure: failure}
	case "device":
		decision, known := deviceDecisionValues[f["decision"]]
		if !known {
			return nil, false
		}
		d := &mdmreportv1.DeviceDecision{Bus: deviceBuses[f["bus"]], Kind: deviceKindValues[f["kind"]], Decision: decision}
		if serial.MatchString(f["serial"]) {
			d.Serial = f["serial"]
		}
		e.Event = &mdmreportv1.AuditEvent_Device{Device: d}
	default:
		return nil, false
	}
	return e, true
}

// sendOutcome is the outcome of a send of files or of text, from the word
// osixia-atoll-agent writes: those of FileSendState.Outcome (OUTCOME_…),
// STARTED and NOT_STARTED, and those of the sends of text.
func sendOutcome(word string) mdmreportv1.SendOutcome {
	switch word = strings.TrimPrefix(word, "OUTCOME_"); word {
	case "", "UNSPECIFIED":
		return mdmreportv1.SendOutcome_SEND_OUTCOME_UNSPECIFIED
	case "SENT":
		return mdmreportv1.SendOutcome_SEND_OUTCOME_SENT
	case "STARTED":
		return mdmreportv1.SendOutcome_SEND_OUTCOME_STARTED
	case "NOT_STARTED", "REFUSED":
		return mdmreportv1.SendOutcome_SEND_OUTCOME_REFUSED
	case "CANCELED", "SOURCE_CANCELED":
		return mdmreportv1.SendOutcome_SEND_OUTCOME_CANCELLED
	}
	return mdmreportv1.SendOutcome_SEND_OUTCOME_FAILED
}
