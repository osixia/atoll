package mdmjournal

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/systemaudit"
)

// The records of the audit of the kernel taken (contracts/systemaudit),
// read by journald on its audit socket, where the kernel alone writes
// (_TRANSPORT=audit): a system call caught by a rule (SYSCALL), a change
// of the audit itself (CONFIG_CHANGE). Neither can come from a program,
// the kernel relaying only the types of user space (1100 to 1199, 2100 to
// 2999) it is given. Of each, its fields that journald read from the
// record, checked: never the line of the command (PROCTITLE), a path
// (PATH, CWD), the name a process gives itself (comm) nor a key out of
// the list.
const (
	auditSyscall = "1300"
	auditConfig  = "1305"
)

// The architectures of the records: x86_64 and its 32 bits.
const (
	archX86_64 = "c000003e"
	archI386   = "40000003"
)

// syscallNames are the names of the system calls the rules watch, and of
// those that change a watched file, by architecture and number; any other
// is « other ».
var syscallNames = map[string]map[string]string{
	archX86_64: {
		"59": "execve", "322": "execveat", "175": "init_module", "313": "finit_module", "176": "delete_module",
		"101": "ptrace", "310": "process_vm_readv", "311": "process_vm_writev",
		"173": "ioperm", "172": "iopl", "154": "modify_ldt",
		"165": "mount", "166": "umount2", "429": "move_mount", "432": "fsmount",
		"164": "settimeofday", "227": "clock_settime",
		"2": "open", "257": "openat", "437": "openat2", "85": "creat", "76": "truncate", "77": "ftruncate",
		"82": "rename", "264": "renameat", "316": "renameat2", "87": "unlink", "263": "unlinkat",
		"83": "mkdir", "258": "mkdirat", "84": "rmdir", "86": "link", "265": "linkat", "88": "symlink", "266": "symlinkat",
		"90": "chmod", "91": "fchmod", "268": "fchmodat", "452": "fchmodat2",
		"92": "chown", "93": "fchown", "94": "lchown", "260": "fchownat",
		"188": "setxattr", "189": "lsetxattr", "190": "fsetxattr", "197": "removexattr", "198": "lremovexattr", "199": "fremovexattr",
	},
	archI386: {
		"11": "execve", "358": "execveat", "128": "init_module", "350": "finit_module", "129": "delete_module",
		"26": "ptrace", "347": "process_vm_readv", "348": "process_vm_writev",
		"101": "ioperm", "110": "iopl", "123": "modify_ldt",
		"21": "mount", "22": "umount", "52": "umount2", "429": "move_mount", "432": "fsmount",
		"79": "settimeofday", "25": "stime", "264": "clock_settime", "404": "clock_settime64",
	},
}

var (
	// auditID is an account as the kernel writes it, 4294967295 for none.
	auditID = regexp.MustCompile(`^[0-9]{1,10}$`)
	// systemProgram is a program of the system, in its /usr signed with it,
	// no name starting with a dot: any other path, that a person or a
	// program can choose, is « other ».
	systemProgram = regexp.MustCompile(`^/usr/(bin|sbin|lib|libexec)(/[A-Za-z0-9_+][A-Za-z0-9._+-]{0,63}){1,6}$`)
)

// The changes of the audit, by the operation of CONFIG_CHANGE.
const (
	ChangeRuleAdded   = "rule-added"
	ChangeRuleRemoved = "rule-removed"
	ChangeRuleUpdated = "rule-updated"
	ChangeEnabled     = "enabled"
	ChangeDisabled    = "disabled"
	ChangeDaemon      = "daemon"
	ChangeOther       = "other"
)

// systemAudit reads a record of the audit of the kernel; false for one of
// another type, or a system call out of the rules (a denial of AppArmor
// gives one too, without a key).
func systemAudit(field func(string) string) (string, map[string]string, bool) {
	fields := map[string]string{}
	if login, ok := auditAccount(field("_AUDIT_LOGINUID")); ok {
		fields["login_uid"] = login
	}
	key, keyed := auditKey(field("_AUDIT_FIELD_KEY"))
	switch field("_AUDIT_TYPE") {
	case auditSyscall:
		if !keyed {
			return "", nil, false
		}
		fields["rule"] = key
		fields["syscall"] = syscallName(field("_AUDIT_FIELD_ARCH"), field("_AUDIT_FIELD_SYSCALL"))
		switch s := field("_AUDIT_FIELD_SUCCESS"); s {
		case "yes", "no":
			fields["success"] = s
		}
		for name, journal := range map[string]string{"uid": "_UID", "euid": "_EUID"} {
			if id, ok := auditAccount(field(journal)); ok {
				fields[name] = id
			}
		}
		fields["program"] = knownProgram(field("_EXE"))
		return "system-audit", fields, true
	case auditConfig:
		if keyed {
			fields["rule"] = key
		}
		fields["change"] = auditChange(field)
		switch field("_AUDIT_FIELD_RES") {
		case "1":
			fields["success"] = "yes"
		case "0":
			fields["success"] = "no"
		}
		return "audit-config", fields, true
	}
	return "", nil, false
}

// auditKey is the key of a rule as the kernel writes it, quoted, when it
// is one of the list: (null) for none, in hexadecimal for several.
func auditKey(raw string) (string, bool) {
	key, ok := strings.CutPrefix(raw, `"`)
	if key, found := strings.CutSuffix(key, `"`); ok && found && slices.Contains(systemaudit.Keys, key) {
		return key, true
	}
	return "", false
}

func auditAccount(s string) (string, bool) {
	if !auditID.MatchString(s) {
		return "", false
	}
	if _, err := strconv.ParseUint(s, 10, 32); err != nil {
		return "", false
	}
	return s, true
}

func syscallName(arch, number string) string {
	if name, ok := syscallNames[arch][number]; ok {
		return name
	}
	return "other"
}

// knownProgram is a program of the system, « other » for any other path.
func knownProgram(exe string) string {
	if systemProgram.MatchString(exe) {
		return exe
	}
	return "other"
}

// auditChange is what a CONFIG_CHANGE changed: a rule (op=add_rule,
// remove_rule, updated_rules), or a setting (op=set), audit_enabled and
// audit_pid named, any other « other ».
func auditChange(field func(string) string) string {
	switch strings.Trim(field("_AUDIT_FIELD_OP"), `"`) {
	case "add_rule":
		return ChangeRuleAdded
	case "remove_rule":
		return ChangeRuleRemoved
	case "updated_rules":
		return ChangeRuleUpdated
	case "set":
		switch enabled := field("_AUDIT_FIELD_AUDIT_ENABLED"); {
		case enabled == "0":
			return ChangeDisabled
		case enabled == "1" || enabled == "2":
			return ChangeEnabled
		case auditID.MatchString(field("_AUDIT_FIELD_AUDIT_PID")):
			return ChangeDaemon
		}
	}
	return ChangeOther
}

var auditRules = map[string]mdmreportv1.AuditRule{
	systemaudit.KeyIdentity: mdmreportv1.AuditRule_AUDIT_RULE_IDENTITY,
	systemaudit.KeyConfig:   mdmreportv1.AuditRule_AUDIT_RULE_SYSTEM_CONFIG,
	systemaudit.KeyAppArmor: mdmreportv1.AuditRule_AUDIT_RULE_APPARMOR,
	systemaudit.KeyDiskKeys: mdmreportv1.AuditRule_AUDIT_RULE_DISK_KEYS,
	systemaudit.KeyAudit:    mdmreportv1.AuditRule_AUDIT_RULE_AUDIT,
	systemaudit.KeyTime:     mdmreportv1.AuditRule_AUDIT_RULE_TIME,
	systemaudit.KeyEtc:      mdmreportv1.AuditRule_AUDIT_RULE_ETC,
	systemaudit.KeyModules:  mdmreportv1.AuditRule_AUDIT_RULE_MODULES,
	systemaudit.KeyPtrace:   mdmreportv1.AuditRule_AUDIT_RULE_PTRACE,
	systemaudit.KeyLowLevel: mdmreportv1.AuditRule_AUDIT_RULE_LOW_LEVEL,
	systemaudit.KeyRootExec: mdmreportv1.AuditRule_AUDIT_RULE_ROOT_EXEC,
	systemaudit.KeyMounts:   mdmreportv1.AuditRule_AUDIT_RULE_MOUNTS,
}

var auditChanges = map[string]mdmreportv1.AuditChange{
	ChangeRuleAdded:   mdmreportv1.AuditChange_AUDIT_CHANGE_RULE_ADDED,
	ChangeRuleRemoved: mdmreportv1.AuditChange_AUDIT_CHANGE_RULE_REMOVED,
	ChangeRuleUpdated: mdmreportv1.AuditChange_AUDIT_CHANGE_RULE_UPDATED,
	ChangeEnabled:     mdmreportv1.AuditChange_AUDIT_CHANGE_ENABLED,
	ChangeDisabled:    mdmreportv1.AuditChange_AUDIT_CHANGE_DISABLED,
	ChangeDaemon:      mdmreportv1.AuditChange_AUDIT_CHANGE_DAEMON,
	ChangeOther:       mdmreportv1.AuditChange_AUDIT_CHANGE_OTHER,
}

// systemAuditEvent gives a record of the audit of the kernel as the MDM is
// given it, its fields checked again; false for a system call without a
// rule of the list or a change of an unknown kind.
func systemAuditEvent(r Record) (*mdmreportv1.SystemAudit, bool) {
	f := r.Fields
	a := &mdmreportv1.SystemAudit{Rule: auditRules[f["rule"]], Success: f["success"] == "yes"}
	account := func(key string) uint32 {
		if _, ok := auditAccount(f[key]); !ok {
			return 1<<32 - 1
		}
		n, _ := strconv.ParseUint(f[key], 10, 32)
		return uint32(n)
	}
	a.LoginUid = account("login_uid")
	switch r.Kind {
	case "system-audit":
		if a.Rule == mdmreportv1.AuditRule_AUDIT_RULE_UNSPECIFIED {
			return nil, false
		}
		a.Syscall = "other"
		for _, names := range syscallNames {
			for _, name := range names {
				if name == f["syscall"] {
					a.Syscall = name
				}
			}
		}
		a.Uid, a.Euid = account("uid"), account("euid")
		a.Program = knownProgram(f["program"])
	case "audit-config":
		change, ok := auditChanges[f["change"]]
		if !ok {
			return nil, false
		}
		a.Change = change
	default:
		return nil, false
	}
	return a, true
}
