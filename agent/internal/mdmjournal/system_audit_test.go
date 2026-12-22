package mdmjournal

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
)

// auditEntry is a record of the audit of the kernel as journald writes it
// from its audit socket: no unit, the fields of the record mapped.
func auditEntry(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	e := map[string]any{"_SYSTEMD_UNIT": nil, "_EXE": nil, "_TRANSPORT": "audit", "SYSLOG_IDENTIFIER": "audit"}
	maps.Copy(e, fields)
	return entry(t, e)
}

// A change of /etc/passwd: its rule, its call, its accounts and its
// program; never its command line, the name the process gave itself, its
// path nor its directory.
var passwdChanged = map[string]any{
	"_AUDIT_TYPE": "1300", "_AUDIT_TYPE_NAME": "SYSCALL", "_AUDIT_ID": "812",
	"MESSAGE":           `SYSCALL arch=c000003e syscall=82 success=yes exit=0 comm="MotDePasse" exe="/usr/sbin/useradd" key="identity"`,
	"_AUDIT_FIELD_ARCH": "c000003e", "_AUDIT_FIELD_SYSCALL": "82", "_AUDIT_FIELD_SUCCESS": "yes", "_AUDIT_FIELD_EXIT": "0",
	"_AUDIT_FIELD_A0": "7ffd", "_PID": "4321", "_UID": "0", "_EUID": "0", "_AUDIT_LOGINUID": "30001", "_AUDIT_SESSION": "3",
	"_COMM": "MotDePasse", "_EXE": "/usr/sbin/useradd", "_CMDLINE": "useradd Contenu", "_AUDIT_FIELD_CWD": "/chemin",
	"_AUDIT_FIELD_KEY": `"identity"`,
}

func TestSelectSystemAudit(t *testing.T) {
	r, cursor, ok := Select(auditEntry(t, passwdChanged), exe)
	if !ok || cursor == "" || r.Kind != "system-audit" {
		t.Fatalf("%v %q %+v", ok, cursor, r)
	}
	want := map[string]string{"rule": "identity", "syscall": "rename", "success": "yes", "uid": "0", "euid": "0",
		"login_uid": "30001", "program": "/usr/sbin/useradd"}
	if !maps.Equal(r.Fields, want) {
		t.Fatalf("%v", r.Fields)
	}
	checkNever(t, r)
	e, ok := Event(r)
	a := e.GetSystemAudit()
	if !ok || a.Rule != mdmreportv1.AuditRule_AUDIT_RULE_IDENTITY || a.Syscall != "rename" || !a.Success || a.Uid != 0 ||
		a.LoginUid != 30001 || a.Program != "/usr/sbin/useradd" || a.Change != mdmreportv1.AuditChange_AUDIT_CHANGE_UNSPECIFIED ||
		e.TimeUnix != 1_800_000_000 {
		t.Fatalf("%v %v", ok, e)
	}

	// A program a person or a process could name is « other »; a call of
	// 32 bits by its name; an unknown call, a session that is none.
	for exePath, program := range map[string]string{
		"/home/people/Documents/Impots": "other", "/usr/bin/useradd (deleted)": "other", "/usr/bin/../../tmp/x": "other",
		"/usr/bin/.x": "other", "/tmp/x": "other", "/usr/lib/systemd/systemd-executor": "/usr/lib/systemd/systemd-executor",
	} {
		fields := maps.Clone(passwdChanged)
		fields["_EXE"], fields["_AUDIT_FIELD_ARCH"], fields["_AUDIT_FIELD_SYSCALL"], fields["_AUDIT_LOGINUID"] = exePath, "40000003", "11", "4294967295"
		r, _, ok := Select(auditEntry(t, fields), exe)
		if !ok || r.Fields["program"] != program || r.Fields["syscall"] != "execve" || r.Fields["login_uid"] != "4294967295" {
			t.Fatalf("%s: %v %v", exePath, ok, r.Fields)
		}
	}
	fields := maps.Clone(passwdChanged)
	fields["_AUDIT_FIELD_SYSCALL"] = "999"
	if r, _, _ := Select(auditEntry(t, fields), exe); r.Fields["syscall"] != "other" {
		t.Fatalf("%v", r.Fields)
	}

	// Left out: a call without a key of the list (a denial of AppArmor
	// gives one), a key out of the list, the other types (a path, the
	// command line, a message of a program relayed by the kernel), the
	// same fields from another transport.
	for name, change := range map[string]map[string]any{
		"no key":        {"_AUDIT_FIELD_KEY": "(null)"},
		"no key field":  {"_AUDIT_FIELD_KEY": nil},
		"other key":     {"_AUDIT_FIELD_KEY": `"Contenu"`},
		"unquoted":      {"_AUDIT_FIELD_KEY": "identity"},
		"several keys":  {"_AUDIT_FIELD_KEY": "6964656E74697479016574630A"},
		"path":          {"_AUDIT_TYPE": "1302", "_AUDIT_FIELD_NAME": "/etc/passwd"},
		"command line":  {"_AUDIT_TYPE": "1327"},
		"user space":    {"_AUDIT_TYPE": "1100"},
		"service start": {"_AUDIT_TYPE": "1130"},
		"stdout":        {"_TRANSPORT": "stdout"},
		"kernel log":    {"_TRANSPORT": "kernel"},
	} {
		fields := maps.Clone(passwdChanged)
		maps.Copy(fields, change)
		if r, _, ok := Select(auditEntry(t, fields), exe); ok {
			t.Fatalf("%s: taken %+v", name, r)
		}
	}
}

func TestSelectAuditChange(t *testing.T) {
	for _, c := range []struct {
		fields map[string]any
		want   map[string]string
		change mdmreportv1.AuditChange
		rule   mdmreportv1.AuditRule
	}{
		{map[string]any{"_AUDIT_FIELD_OP": "set", "_AUDIT_FIELD_AUDIT_ENABLED": "0", "_AUDIT_FIELD_OLD": "1", "_AUDIT_LOGINUID": "4294967295", "_AUDIT_FIELD_RES": "1"},
			map[string]string{"change": "disabled", "login_uid": "4294967295", "success": "yes"}, mdmreportv1.AuditChange_AUDIT_CHANGE_DISABLED, 0},
		{map[string]any{"_AUDIT_FIELD_OP": "set", "_AUDIT_FIELD_AUDIT_ENABLED": "1", "_AUDIT_FIELD_RES": "1"},
			map[string]string{"change": "enabled", "success": "yes"}, mdmreportv1.AuditChange_AUDIT_CHANGE_ENABLED, 0},
		{map[string]any{"_AUDIT_FIELD_OP": "set", "_AUDIT_FIELD_AUDIT_PID": "0", "_AUDIT_FIELD_RES": "1"},
			map[string]string{"change": "daemon", "success": "yes"}, mdmreportv1.AuditChange_AUDIT_CHANGE_DAEMON, 0},
		{map[string]any{"_AUDIT_FIELD_OP": "remove_rule", "_AUDIT_FIELD_KEY": `"identity"`, "_AUDIT_FIELD_LIST": "4", "_AUDIT_FIELD_RES": "1"},
			map[string]string{"change": "rule-removed", "rule": "identity", "success": "yes"}, mdmreportv1.AuditChange_AUDIT_CHANGE_RULE_REMOVED, mdmreportv1.AuditRule_AUDIT_RULE_IDENTITY},
		// A rule of root out of the list: added, its key never told.
		{map[string]any{"_AUDIT_FIELD_OP": "add_rule", "_AUDIT_FIELD_KEY": `"MotDePasse"`, "_AUDIT_FIELD_RES": "0"},
			map[string]string{"change": "rule-added", "success": "no"}, mdmreportv1.AuditChange_AUDIT_CHANGE_RULE_ADDED, 0},
		{map[string]any{"_AUDIT_FIELD_OP": "updated_rules", "_AUDIT_FIELD_PATH": "/chemin", "_AUDIT_FIELD_KEY": `"etc"`, "_AUDIT_FIELD_RES": "1"},
			map[string]string{"change": "rule-updated", "rule": "etc", "success": "yes"}, mdmreportv1.AuditChange_AUDIT_CHANGE_RULE_UPDATED, mdmreportv1.AuditRule_AUDIT_RULE_ETC},
		{map[string]any{"_AUDIT_FIELD_OP": "Contenu"},
			map[string]string{"change": "other"}, mdmreportv1.AuditChange_AUDIT_CHANGE_OTHER, 0},
	} {
		fields := map[string]any{"_AUDIT_TYPE": "1305", "_AUDIT_TYPE_NAME": "CONFIG_CHANGE", "MESSAGE": "CONFIG_CHANGE Contenu"}
		maps.Copy(fields, c.fields)
		r, _, ok := Select(auditEntry(t, fields), exe)
		if !ok || r.Kind != "audit-config" || !maps.Equal(r.Fields, c.want) {
			t.Fatalf("%v: %v %+v", c.fields, ok, r)
		}
		checkNever(t, r)
		e, ok := Event(r)
		if a := e.GetSystemAudit(); !ok || a.Change != c.change || a.Rule != c.rule || a.Program != "" {
			t.Fatalf("%v: %v", c.fields, e)
		}
	}
}

// journalctl reads the two types of the audit, by the transport only the
// kernel writes.
func TestMatchesSystemAudit(t *testing.T) {
	m := Matches()
	i := slices.Index(m, "_TRANSPORT=audit")
	if i < 1 || m[i-1] != "+" || !slices.Equal(m[i+1:i+3], []string{"_AUDIT_TYPE=1300", "_AUDIT_TYPE=1305"}) {
		t.Fatalf("%v", m)
	}
}

// A queue read back is checked again: a field out of its pattern is left
// out, a record without a rule of the list, or of a change unknown, goes
// nowhere.
func TestSystemAuditEventChecked(t *testing.T) {
	r := Record{Time: 1, Kind: "system-audit", Fields: map[string]string{"rule": "modules", "syscall": "rm -rf",
		"program": "/home/x", "uid": "-1", "euid": "99999999999", "login_uid": "abc", "success": "yes"}}
	e, ok := Event(r)
	a := e.GetSystemAudit()
	if !ok || a.Rule != mdmreportv1.AuditRule_AUDIT_RULE_MODULES || a.Syscall != "other" || a.Program != "other" ||
		a.Uid != 1<<32-1 || a.Euid != 1<<32-1 || a.LoginUid != 1<<32-1 {
		t.Fatalf("%v %v", ok, e)
	}
	for _, r := range []Record{
		{Kind: "system-audit", Fields: map[string]string{"rule": "Contenu"}},
		{Kind: "audit-config", Fields: map[string]string{"change": "Contenu"}},
	} {
		if e, ok := Event(r); ok {
			t.Fatalf("%v", e)
		}
	}
	data, _ := json.Marshal(e)
	if strings.Contains(string(data), "rm -rf") || strings.Contains(string(data), "/home") {
		t.Fatal(string(data))
	}
}
