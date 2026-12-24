// Package mdmjournal keeps the copy of the journal of the computer for its
// MDM, with the secure journal on (ARCHITECTURE.md 13.2, « Journal
// sécurisé »): the audit of osixia-atoll-agent, the failures of the
// computer and the records of the rules of the audit of the kernel
// (system_audit.go), read from journald and chosen by a list of what may go, never
// by a list of what may not; then kept in a bounded queue until the MDM
// takes them. Nothing of a message goes but the fields this list names,
// each checked against a closed pattern: no content, no name of a Wi-Fi
// network; of a link, its host name alone.
package mdmjournal

import (
	"encoding/json"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/weburl"
)

// Record is one entry of the journal as the MDM is given it.
type Record struct {
	// Number is its number in the queue, from 1, never used again
	// (Queue.Read).
	Number uint64 `json:"number"`
	// Time is when journald received it, in microseconds since 1970.
	Time int64 `json:"time"`
	// Kind names the entry, one of the kinds below.
	Kind string `json:"kind"`
	// Fields are those the list gives for its kind, checked.
	Fields map[string]string `json:"fields,omitempty"`
}

// AgentUnit is the unit of osixia-atoll-agent, whose audit lines are read.
const AgentUnit = "osixia-atoll-agent.service"

// The identifiers of the messages of systemd that tell a failure: a unit
// that entered the failed state (PID 1), a program that crashed
// (systemd-coredump). See the catalog of systemd (sd-messages.h).
const (
	messageUnitFailed = "be02cf6855d2428ba40df7e9d022f03d"
	messageCoredump   = "fc2e22bc6ee647b6b90729ab34a250b1"
)

// Matches are the matches journalctl reads with, the kinds Select keeps;
// Select checks each entry again, journalctl being only a first sort.
func Matches() []string {
	return []string{
		"_SYSTEMD_UNIT=" + AgentUnit,
		"+", "_PID=1", "MESSAGE_ID=" + messageUnitFailed,
		"+", "MESSAGE_ID=" + messageCoredump,
		"+", "_TRANSPORT=kernel", "PRIORITY=0", "PRIORITY=1", "PRIORITY=2", "PRIORITY=3",
		"+", "_TRANSPORT=audit", "_AUDIT_TYPE=" + auditSyscall, "_AUDIT_TYPE=" + auditConfig,
	}
}

var (
	isletID   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	number    = regexp.MustCompile(`^[0-9]{1,20}$`)
	word      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	boolean   = regexp.MustCompile(`^(true|false)$`)
	subsystem = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	// personID is a person by her identifier.
	personID = regexp.MustCompile(`^[a-z0-9]{1,32}$`)
	// tunnelID is a private network by its identifier, drawn at random
	// (vpnvm.ValidID); version that of the system or of an islet.
	tunnelID = regexp.MustCompile(`^[0-9a-f]{12}$`)
	version  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~-]{0,63}$`)
	// restartNeeded is the only refusal of an islet given: the delay to
	// restart past.
	restartNeeded = regexp.MustCompile(`^restart-needed$`)
	// unitName is a unit of Osixia Atoll, its instance a word.
	unitName = regexp.MustCompile(`^osixia-atoll-[a-z0-9-]{1,48}(@[A-Za-z0-9_-]{1,32})?\.(service|socket|mount|timer)$`)
	// goLogPrefix is the date and time the log package of Go writes first.
	goLogPrefix = regexp.MustCompile(`^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} `)
)

// systemUnits are the units of the system named as they are when they
// fail; any other is « other ».
var systemUnits = map[string]bool{
	"systemd-journald.service": true, "systemd-logind.service": true, "systemd-udevd.service": true,
	"osixia-atoll-time.service": true, "systemd-timesyncd.service": true, "systemd-networkd.service": true, "systemd-resolved.service": true,
	"NetworkManager.service": true, "bluetooth.service": true, "libvirtd.service": true,
	"virtqemud.service": true, "virtlogd.service": true, "dbus.service": true, "polkit.service": true,
	"upower.service": true, "power-profiles-daemon.service": true, "systemd-tmpfiles-setup.service": true,
	"systemd-modules-load.service": true, "systemd-sysusers.service": true, "systemd-pcrphase.service": true,
}

// auditLine are the fields kept of each audit line of osixia-atoll-agent
// written as key=value, by its kind, and the pattern of each: the islets
// by their identifier, numbers, words, the SHA-256 of a copied text; a
// path keeps its last name alone, as a file name, without the SHA-256 of
// the file; a device its bus, its kind, its serial number and the decision
// (DeviceDecision.Line) (ARCHITECTURE.md 7.3). The host name of a link (host=) goes
// checked by weburl.CheckHost, never the rest of its address.
var auditLine = map[string]map[string]*regexp.Regexp{
	"clipboard-send": {"source": isletID, "destination": isletID, "kind": word, "bytes": number, "sha256": sha256Hex, "host": nil, "outcome": word, "reason": word},
	"file-send": {"source": isletID, "destination": isletID, "offer": number, "items": number, "files": number, "folders": number,
		"total_bytes": number, "reported_bytes": number, "outcome": word, "reason": word},
	"file-send-file":             {"source": isletID, "destination": isletID, "offer": number, "bytes": number, "path": nil},
	"file-send-file-interrupted": {"source": isletID, "destination": isletID, "offer": number, "bytes": number, "path": nil},
	"file-send-made-safe":        {"source": isletID, "destination": isletID, "offer": number, "imposed": boolean},
	"file-send-made-safe-end":    {"source": isletID, "destination": isletID, "offer": number, "left_out": number},
	"system-vm":                  {"vm": word, "state": word},
	"device":                     {"bus": deviceBus, "kind": deviceKind, "serial": serial, "decision": deviceDecision},
	// The actions under the administrator code and the changes of the
	// rules, imputed (ARCHITECTURE.md 13.2, « Imputation »): the person
	// of the session by her identifier (admin.Imputation).
	"policy-computer-changed":            imputed,
	"policy-organization-changed":        imputed,
	"policy-person-changed":              imputed,
	"admin-mode-opened":                  imputed,
	"admin-code-set":                     imputed,
	"admin-code-changed":                 imputed,
	"admin-code-removed":                 imputed,
	"admin-recovery-authorized":          imputed,
	"admin-initial-code-used":            imputed,
	"admin-tpm-unlocked":                 imputed,
	"admin-person-admitted":              imputed,
	"admin-code-drawn":                   {},
	"admin-code-replaced":                {},
	"computer-vpn-key-changed":           imputed,
	"computer-vpn-certificate-installed": imputed,
	"network-key-changed":                imputed,
	"network-certificate-installed":      imputed,
	// The tries of the codes, the vaults, the tunnels and the updates
	// (ARCHITECTURE.md 13.2, « Codes, espaces, réseaux privés et mises à
	// jour »), their words checked against closed lists by Event.
	"vault-code":         {"session": personID, "use": word, "by": word, "outcome": word, "repeated": number},
	"activation-code":    {"session": personID, "outcome": word, "repeated": number},
	"admin-code-refused": {"session": personID, "reason": word, "repeated": number},
	"vault-created":      {"session": personID},
	"vault-closed":       {"session": personID, "reason": word},
	"tunnel":             {"id": tunnelID, "state": word, "reason": word, "repeated": number},
	"update-failed":      {"what": word, "step": word, "version": version, "islet": isletID, "reason": word, "repeated": number},
	"update-done":        {"what": word, "version": version, "islet": isletID, "repeated": number},
	"state-returned":     {"version": version, "from": version},
	"islet-refused":      {"reason": restartNeeded, "version": version, "repeated": number},
}

// ValidVersion tells whether v may be written in an audit line as the
// version of an update.
func ValidVersion(v string) bool { return version.MatchString(v) }

// imputed are the fields of a line imputed.
var imputed = map[string]*regexp.Regexp{"session": personID}

// auditRequired is the field without which a line of a kind is left out:
// a device taken back is not told (ARCHITECTURE.md 7.3).
var auditRequired = map[string]string{"device": "decision", "vault-code": "outcome", "activation-code": "outcome",
	"admin-code-refused": "reason", "tunnel": "state", "update-failed": "what", "update-done": "what", "islet-refused": "reason", "state-returned": "from"}

// Select gives the record of entry, a JSON object as journalctl --output
// json writes it, and the cursor of the entry; false when no kind of the
// list takes it. agentExe is the program of osixia-atoll-agent: a line of
// its unit from another program is left out.
func Select(entry []byte, agentExe string) (Record, string, bool) {
	var raw map[string]json.RawMessage
	if json.Unmarshal(entry, &raw) != nil {
		return Record{}, "", false
	}
	// Every field read is a string; journalctl writes an array for a field
	// given twice or a binary one, never taken.
	field := func(name string) string {
		var s string
		if v, ok := raw[name]; !ok || json.Unmarshal(v, &s) != nil {
			return ""
		}
		return s
	}
	cursor := field("__CURSOR")
	t, err := strconv.ParseInt(field("__REALTIME_TIMESTAMP"), 10, 64)
	if err != nil || t <= 0 || !ValidCursor(cursor) {
		return Record{}, "", false
	}
	r := Record{Time: t}
	switch {
	// The records of the audit of the kernel (system_audit.go).
	case field("_TRANSPORT") == "audit":
		kind, fields, ok := systemAudit(field)
		if !ok {
			return Record{}, "", false
		}
		r.Kind, r.Fields = kind, fields
	// The trusted fields (_…) are journald's, never the program's.
	case field("_SYSTEMD_UNIT") == AgentUnit && field("_EXE") == agentExe && agentExe != "" && field("_TRANSPORT") == "stdout":
		kind, fields, ok := auditRecord(field("MESSAGE"))
		if !ok {
			return Record{}, "", false
		}
		r.Kind, r.Fields = kind, fields
	case field("_PID") == "1" && field("_UID") == "0" && field("MESSAGE_ID") == messageUnitFailed:
		r.Kind, r.Fields = "service-failed", map[string]string{"unit": knownUnit(field("UNIT"))}
	case field("_UID") == "0" && field("MESSAGE_ID") == messageCoredump && strings.HasPrefix(field("_SYSTEMD_UNIT"), "systemd-coredump@"):
		r.Kind, r.Fields = "program-crashed", map[string]string{"unit": knownUnit(field("COREDUMP_UNIT"))}
	case field("_TRANSPORT") == "kernel":
		p := field("PRIORITY")
		if p != "0" && p != "1" && p != "2" && p != "3" {
			return Record{}, "", false
		}
		r.Kind, r.Fields = "kernel-error", map[string]string{"priority": p}
		if s := field("_KERNEL_SUBSYSTEM"); subsystem.MatchString(s) {
			r.Fields["subsystem"] = s
		}
	default:
		return Record{}, "", false
	}
	return r, cursor, true
}

// knownUnit is the name of a unit of Osixia Atoll or of a system unit of
// the list, « other » for any other: a unit can carry a path or a name.
func knownUnit(name string) string {
	if unitName.MatchString(name) || systemUnits[name] {
		return name
	}
	return "other"
}

// auditRecord reads one line of osixia-atoll-agent.
func auditRecord(message string) (string, map[string]string, bool) {
	message = goLogPrefix.ReplaceAllString(message, "")
	kind, rest, _ := strings.Cut(message, " ")
	keys, ok := auditLine[kind]
	if !ok {
		return "", nil, false
	}
	fields := map[string]string{}
	for rest != "" {
		key, value, next, ok := pair(rest)
		if !ok {
			return "", nil, false
		}
		rest = next
		pattern, listed := keys[key]
		if !listed {
			continue
		}
		if key == "path" {
			name := path.Base(value)
			if files.CheckName(name) != nil {
				continue
			}
			fields["name"] = name
			continue
		}
		if key == "host" {
			if value == "invalid" || weburl.CheckHost(value) == nil {
				fields["host"] = strings.ToLower(value)
			}
			continue
		}
		if pattern.MatchString(value) {
			fields[key] = value
		}
	}
	if required, ok := auditRequired[kind]; ok && fields[required] == "" {
		return "", nil, false
	}
	return kind, fields, true
}

// pair reads key=value at the start of s, the value quoted by Go (%q) or a
// word up to the next space, and gives what follows.
func pair(s string) (key, value, rest string, ok bool) {
	key, after, found := strings.Cut(s, "=")
	if !found || key == "" || strings.ContainsAny(key, " \"") {
		return "", "", "", false
	}
	if strings.HasPrefix(after, `"`) {
		quoted, err := strconv.QuotedPrefix(after)
		if err != nil {
			return "", "", "", false
		}
		if value, err = strconv.Unquote(quoted); err != nil {
			return "", "", "", false
		}
		after = after[len(quoted):]
	} else {
		value, after, _ = strings.Cut(after, " ")
		after = " " + after
		if after == " " {
			after = ""
		}
	}
	if after != "" && after[0] != ' ' {
		return "", "", "", false
	}
	return key, value, strings.TrimPrefix(after, " "), true
}

// cursorPattern is the cursor of journald: letters, digits and = ; - _.
var cursorPattern = regexp.MustCompile(`^[0-9A-Za-z=;_-]{1,512}$`)

// ValidCursor tells whether s may be given to journalctl as a cursor.
func ValidCursor(s string) bool { return cursorPattern.MatchString(s) }
