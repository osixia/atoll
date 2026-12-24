package mdmjournal

import (
	"bytes"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"google.golang.org/protobuf/proto"
)

// journalOf captures what the log package writes until the test ends.
func journalOf(t *testing.T) func() string {
	t.Helper()
	FlushRepeated()
	var mu sync.Mutex
	var out bytes.Buffer
	writer, flags := log.Writer(), log.Flags()
	log.SetOutput(writerFunc(func(b []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return out.Write(b) }))
	log.SetFlags(0)
	t.Cleanup(func() { FlushRepeated(); log.SetOutput(writer); log.SetFlags(flags) })
	return func() string { mu.Lock(); defer mu.Unlock(); return out.String() }
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// The first line is written at once, its repetitions counted, then written
// together; another line is not held back.
func TestLogRepeated(t *testing.T) {
	defer func(d time.Duration) { repeatWindow = d }(repeatWindow)
	repeatWindow = 100 * time.Millisecond
	journal := journalOf(t)
	for range 50 {
		LogRepeated("tunnel id=a state=up")
	}
	LogRepeated("tunnel id=b state=up")
	if got := journal(); got != "tunnel id=a state=up\ntunnel id=b state=up\n" {
		t.Fatalf("%q", got)
	}
	want := "tunnel id=a state=up\ntunnel id=b state=up\ntunnel id=a state=up repeated=49\n"
	for end := time.Now().Add(5 * time.Second); journal() != want; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%q", journal())
		}
	}
	repeats.Lock()
	r := repeats.lines["tunnel id=b state=up"]
	if r == nil || r.timer != nil {
		t.Error("a timer for a line that did not come again")
	}
	repeats.Unlock()
}

// What is still counted is written before osixia-atoll-agent ends.
func TestFlushRepeated(t *testing.T) {
	journal := journalOf(t)
	LogRepeated("x")
	LogRepeated("x")
	FlushRepeated()
	FlushRepeated()
	if got := journal(); got != "x\nx repeated=1\n" {
		t.Fatalf("%q", got)
	}
}

// The codes, the vaults, the tunnels and the updates are given to the MDM
// by closed words and identifiers alone (ARCHITECTURE.md 7.3): anything
// else on the line stays out.
func TestSecurityAuditGiven(t *testing.T) {
	try := func(c *mdmreportv1.CodeTry) *mdmreportv1.AuditEvent {
		return &mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_CodeTry{CodeTry: c}}
	}
	vault := func(c *mdmreportv1.VaultChange) *mdmreportv1.AuditEvent {
		return &mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_VaultChange{VaultChange: c}}
	}
	tunnel := func(c *mdmreportv1.TunnelChange) *mdmreportv1.AuditEvent {
		return &mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_TunnelChange{TunnelChange: c}}
	}
	update := func(c *mdmreportv1.UpdateResult) *mdmreportv1.AuditEvent {
		return &mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_UpdateResult{UpdateResult: c}}
	}
	admin := func(kind mdmreportv1.AdminKind, session string) *mdmreportv1.AuditEvent {
		return &mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_Admin{Admin: &mdmreportv1.AdminOperation{Kind: kind, Session: session}}}
	}
	refused := func(c *mdmreportv1.IsletRefused) *mdmreportv1.AuditEvent {
		return &mdmreportv1.AuditEvent{Event: &mdmreportv1.AuditEvent_IsletRefused{IsletRefused: c}}
	}
	for line, want := range map[string]*mdmreportv1.AuditEvent{
		"state-returned version=2026.12.1 from=2026.12.2":                           {Event: &mdmreportv1.AuditEvent_StateReturned{StateReturned: &mdmreportv1.StateReturned{Version: "2026.12.1", From: "2026.12.2"}}},
		"update-failed what=system step=state-copy version=2026.12.2 reason=failed": update(&mdmreportv1.UpdateResult{Target: mdmreportv1.UpdateTarget_UPDATE_TARGET_SYSTEM, Version: "2026.12.2", Step: mdmreportv1.UpdateStep_UPDATE_STEP_STATE_COPY, Failure: mdmreportv1.UpdateFailure_UPDATE_FAILURE_OTHER}),
		"islet-refused reason=restart-needed version=2.1 repeated=4":                refused(&mdmreportv1.IsletRefused{Version: "2.1", Repeats: 4}),
		// The islet, were it ever on the line, has no field; a version out
		// of its pattern is left out.
		"islet-refused islet=travail name=Impots reason=restart-needed version=2.1": refused(&mdmreportv1.IsletRefused{Version: "2.1"}),
		`islet-refused reason=restart-needed version="Impots de Lucie"`:             refused(&mdmreportv1.IsletRefused{}),
		"computer-vpn-key-changed session=p1":                                       admin(mdmreportv1.AdminKind_ADMIN_KIND_COMPUTER_VPN_KEY_CHANGED, "p1"),
		"computer-vpn-certificate-installed":                                        admin(mdmreportv1.AdminKind_ADMIN_KIND_COMPUTER_VPN_CERTIFICATE_INSTALLED, ""),
		"network-key-changed session=p1":                                            admin(mdmreportv1.AdminKind_ADMIN_KIND_NETWORK_KEY_CHANGED, "p1"),
		"network-certificate-installed name=Bureau":                                 admin(mdmreportv1.AdminKind_ADMIN_KIND_NETWORK_CERTIFICATE_INSTALLED, ""),
		// Neither a key, a certificate, the network nor its server.
		`computer-vpn-key-changed session="Lucie Martin" key=c2VjcmV0 name=Maison server=vpn.example.org`: admin(mdmreportv1.AdminKind_ADMIN_KIND_COMPUTER_VPN_KEY_CHANGED, ""),
		`computer-vpn-certificate-installed session=p1 certificate="Portable de Lucie" id=0123456789ab`:   admin(mdmreportv1.AdminKind_ADMIN_KIND_COMPUTER_VPN_CERTIFICATE_INSTALLED, "p1"),
		"vault-code session=p1 use=open by=pin outcome=wrong": try(&mdmreportv1.CodeTry{Session: "p1", Use: mdmreportv1.CodeUse_CODE_USE_OPEN,
			Check: mdmreportv1.CodeCheck_CODE_CHECK_TPM, Outcome: mdmreportv1.CodeOutcome_CODE_OUTCOME_WRONG}),
		// What was typed, were it ever on the line, has no field.
		"vault-code session=p1 typed=1234 length=4 use=unlock by=key outcome=wait repeated=12": try(&mdmreportv1.CodeTry{Session: "p1", Use: mdmreportv1.CodeUse_CODE_USE_UNLOCK,
			Check: mdmreportv1.CodeCheck_CODE_CHECK_SECURITY_KEY, Outcome: mdmreportv1.CodeOutcome_CODE_OUTCOME_WAIT, Repeats: 12}),
		"activation-code session=p1 outcome=right": try(&mdmreportv1.CodeTry{Session: "p1", Use: mdmreportv1.CodeUse_CODE_USE_ACTIVATION, Outcome: mdmreportv1.CodeOutcome_CODE_OUTCOME_RIGHT}),
		"admin-code-refused session=p1 reason=tpm-wait": try(&mdmreportv1.CodeTry{Session: "p1", Use: mdmreportv1.CodeUse_CODE_USE_ADMINISTRATOR,
			Outcome: mdmreportv1.CodeOutcome_CODE_OUTCOME_TPM_WAIT}),
		"vault-created session=p1":               vault(&mdmreportv1.VaultChange{Session: "p1", State: mdmreportv1.VaultState_VAULT_STATE_CREATED}),
		"vault-closed session=p1 reason=battery": vault(&mdmreportv1.VaultChange{Session: "p1", State: mdmreportv1.VaultState_VAULT_STATE_CLOSED, Closing: mdmreportv1.VaultClosing_VAULT_CLOSING_BATTERY}),
		"tunnel id=0123456789ab state=up":        tunnel(&mdmreportv1.TunnelChange{Id: "0123456789ab", State: mdmreportv1.TunnelState_TUNNEL_STATE_UP}),
		"tunnel id=0123456789ab name=Maison server=vpn.example.org state=down reason=lost repeated=3": tunnel(&mdmreportv1.TunnelChange{Id: "0123456789ab",
			State: mdmreportv1.TunnelState_TUNNEL_STATE_LOST, Repeats: 3}),
		"tunnel id=vpn.example.org state=failed reason=no-answer": tunnel(&mdmreportv1.TunnelChange{State: mdmreportv1.TunnelState_TUNNEL_STATE_FAILED,
			Failure: mdmreportv1.TunnelFailure_TUNNEL_FAILURE_NO_ANSWER}),
		"update-failed what=system step=return version=1.9 reason=refused": update(&mdmreportv1.UpdateResult{Target: mdmreportv1.UpdateTarget_UPDATE_TARGET_SYSTEM, Version: "1.9",
			Step: mdmreportv1.UpdateStep_UPDATE_STEP_RETURN, Failure: mdmreportv1.UpdateFailure_UPDATE_FAILURE_REFUSED}),
		"update-failed what=system step=trial version=2.1 reason=not-started": update(&mdmreportv1.UpdateResult{Target: mdmreportv1.UpdateTarget_UPDATE_TARGET_SYSTEM, Version: "2.1",
			Step: mdmreportv1.UpdateStep_UPDATE_STEP_TRIAL, Failure: mdmreportv1.UpdateFailure_UPDATE_FAILURE_NOT_STARTED}),
		"update-done what=islet islet=travail version=3": update(&mdmreportv1.UpdateResult{Target: mdmreportv1.UpdateTarget_UPDATE_TARGET_ISLET, Islet: "travail", Version: "3", Done: true}),
	} {
		r, _, ok := Select(entry(t, map[string]any{"MESSAGE": line}), exe)
		if !ok {
			t.Errorf("%s: not kept", line)
			continue
		}
		for key, value := range r.Fields {
			for _, private := range []string{"travail", "Impots", "Lucie", "Maison", "example.org", "c2VjcmV0"} {
				if key != "islet" && strings.Contains(value, private) {
					t.Errorf("%s: %s=%s in the queue", line, key, value)
				}
			}
		}
		got, ok := Event(r)
		if got != nil {
			got.TimeUnix = 0
		}
		if !ok || !proto.Equal(got, want) {
			t.Errorf("%s: %v %v", line, ok, got)
		}
	}
	// Without what it tells, or with a word of no list, not given.
	for _, line := range []string{"vault-code session=p1 use=open", "tunnel id=0123456789ab", "update-failed step=trial", "journal state=restored",
		"state-returned", "state-returned version=2026.12.1", `state-returned version=2026.12.1 from="Portable de Lucie"`,
		"islet-refused", "islet-refused version=2.1", "islet-refused reason=rules version=2.1", "islet-refused reason=restart-needed=1", `islet-refused reason=restart-needed version="2.1`,
		"islet-refused reason=restart-needed version", `computer-vpn-key-changed session="p1`, "computer-vpn-key-changed: failed", "computer-vpn-key-changed p1",
		"islet-withdrawal id=travail for=p1 by=organization", "islet-withdrawn id=travail for=p1 by=organization", "secure-journal-key-shown session=p1"} {
		if r, _, ok := Select(entry(t, map[string]any{"MESSAGE": line}), exe); ok {
			t.Errorf("%s: kept %+v", line, r)
		}
	}
	for _, r := range []Record{
		{Kind: "vault-code", Fields: map[string]string{"outcome": "Maison"}},
		{Kind: "tunnel", Fields: map[string]string{"state": "Maison"}},
		{Kind: "update-done", Fields: map[string]string{"what": "Maison"}},
		{Kind: "islet-refused", Fields: map[string]string{"version": "2.1"}},
		{Kind: "islet-refused", Fields: map[string]string{"reason": "Maison"}},
	} {
		if e, ok := Event(r); ok {
			t.Errorf("%+v: given %v", r, e)
		}
	}
}

// A failure in a loop drops its own oldest records, counted, never those
// of the others.
func TestQueueBoundsRepeatedKinds(t *testing.T) {
	q := NewQueue(filepath.Join(t.TempDir(), "mdm-journal.json"), 0)
	q.Read(&Record{Time: 1, Kind: "admin-mode-opened"}, "s=a;i=1")
	for i := range int64(MaxRecords) {
		q.Read(&Record{Time: 2 + i, Kind: "tunnel"}, "s=a;i=2")
	}
	q.Read(&Record{Time: 9000, Kind: "vault-code"}, "s=a;i=3")
	records, dropped := q.Waiting()
	if len(records) != maxOfKind+2 || dropped != MaxRecords-maxOfKind {
		t.Fatalf("%d records, %d dropped", len(records), dropped)
	}
	if records[0].Kind != "admin-mode-opened" || records[1].Time != 2+MaxRecords-maxOfKind || records[len(records)-1].Kind != "vault-code" {
		t.Fatalf("%+v %+v", records[:2], records[len(records)-1])
	}
}

func TestQueueFullAtKindLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mdm-journal.json")
	q := NewQueue(path, 0)
	const other = MaxRecords - maxOfKind
	for i := range int64(other) {
		q.Read(&Record{Time: i + 1, Kind: "vault-created"}, "s=a;i=1")
	}
	for i := range int64(maxOfKind + 1) {
		q.Read(&Record{Time: other + i + 1, Kind: "tunnel"}, "s=a;i=2")
	}
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	saved, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	records, dropped := saved.Waiting()
	if len(records) != MaxRecords || dropped != 1 || saved.Cursor() != "s=a;i=2" {
		t.Fatalf("%d records, %d dropped, cursor %q", len(records), dropped, saved.Cursor())
	}
	if records[0].Time != 1 || records[other-1].Time != other || records[other].Time != other+2 || records[MaxRecords-1].Time != MaxRecords+1 {
		t.Fatal("only the oldest tunnel event should have been dropped")
	}
}

// A device that comes and goes by itself is written once, then counted; one
// that changes its serial number each time loses it past maxSerials, its
// lines then grouped too.
func TestLogDeviceRepeated(t *testing.T) {
	written := journalOf(t)
	serials.lines = nil
	t.Cleanup(func() { serials.lines = nil })
	d := DeviceDecision{Bus: "usb", Kind: "mouse", Serial: "A1", Target: TargetComputer, Decision: DeviceUsed, Reason: ReasonAutomatic}
	for range 1000 {
		LogDeviceRepeated(d)
	}
	if got := written(); strings.Count(got, "\n") != 1 || !strings.Contains(got, `serial="A1"`) {
		t.Fatalf("%q", got)
	}
	for i := range 1000 {
		d.Serial = fmt.Sprintf("B%d", i)
		LogDeviceRepeated(d)
	}
	if got := strings.Count(written(), "\n"); got != maxSerials+1 {
		t.Fatalf("%d lines", got)
	}
	// Known already, it keeps its serial number.
	d.Serial = "A1"
	LogDeviceRepeated(d)
	FlushRepeated()
	if got := written(); !strings.Contains(got, `serial="A1" target="computer" decision=used reason=automatic repeated=1000`) ||
		!strings.Contains(got, `kind=mouse target="computer" decision=used reason=automatic repeated=936`) {
		t.Fatalf("%q", got)
	}
}
