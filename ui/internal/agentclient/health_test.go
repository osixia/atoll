package agentclient

import (
	"strings"
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The states of the system VMs are kept all or none, never a problem made
// up from what the agent did not say.
func TestHealthOf(t *testing.T) {
	sum := strings.Repeat("a", 64)
	ok := []*agentv1.DiagnosticComponent{{Id: "usbvm", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE, Fingerprint: sum}, {Id: "fwvm", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_STARTING}}
	if got := healthOf(ok); len(got) != 2 || got[0] != (Health{"usbvm", "unavailable", sum}) || got[1].State != "starting" {
		t.Fatal(got)
	}
	if got := healthOf([]*agentv1.DiagnosticComponent{{Id: "modules", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}}); len(got) != 1 || got[0].State != "failed" {
		t.Fatal(got)
	}
	if got := healthOf([]*agentv1.DiagnosticComponent{{Id: "journal", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}}); len(got) != 1 || got[0] != (Health{"journal", "failed", ""}) {
		t.Fatalf("journal: %v", got)
	}
	if got := healthOf([]*agentv1.DiagnosticComponent{{Id: "disk", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}}); len(got) != 1 || got[0] != (Health{"disk", "failed", ""}) {
		t.Fatalf("disk: %v", got)
	}
	if got := healthOf([]*agentv1.DiagnosticComponent{{Id: "apparmor", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}}); len(got) != 1 || got[0] != (Health{"apparmor", "failed", ""}) {
		t.Fatal(got)
	}
	if got := healthOf([]*agentv1.DiagnosticComponent{{Id: "libvirt", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}}); len(got) != 1 || got[0] != (Health{"libvirt", "failed", ""}) {
		t.Fatalf("libvirt: %v", got)
	}
	if got := healthOf([]*agentv1.DiagnosticComponent{{Id: "state", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}}); len(got) != 1 || got[0] != (Health{"state", "failed", ""}) {
		t.Fatalf("state: %v", got)
	}
	for name, in := range map[string][]*agentv1.DiagnosticComponent{
		"unknown":              {{Id: "islets", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}},
		"twice":                {{Id: "usbvm"}, {Id: "usbvm"}},
		"fingerprint":          {{Id: "usbvm", Fingerprint: strings.ToUpper(sum)}},
		"version":              {{Id: "usbvm", Version: "1.0"}},
		"too many":             {{Id: "usbvm"}, {Id: "vpnvm"}, {Id: "fwvm"}, {Id: "netvm"}, {Id: "libvirt", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}, {Id: "modules", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}, {Id: "apparmor", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}, {Id: "journal", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}, {Id: "disk", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}, {Id: "state", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED}},
		"modules set":          {{Id: "modules", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY}},
		"libvirt answering":    {{Id: "libvirt", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY}},
		"apparmor on":          {{Id: "apparmor", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY}},
		"apparmor fingerprint": {{Id: "apparmor", State: agentv1.DiagnosticState_DIAGNOSTIC_STATE_FAILED, Fingerprint: sum}},
	} {
		if got := healthOf(in); got != nil {
			t.Errorf("%s: %v", name, got)
		}
	}
}
