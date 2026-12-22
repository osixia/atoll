// Package systemaudit is the audit of the kernel that the secure journal
// adds on our ISO (ARCHITECTURE.md 13.2, « Journal sécurisé »): auditd and
// a short list of rules, running while the option is on, stopped and its
// rules removed when it is turned off. The system of the ISO
// (system-builder) installs the rules and the units; osixia-atoll-agent
// starts and stops them; the copy for the MDM (agent/internal/mdmjournal)
// keeps the records of these rules alone, by their key.
package systemaudit

// The units of the system of the ISO: Unit runs auditd and loads Rules,
// from the start of the computer while Marker exists; OffUnit stops it,
// then removes the rules and turns the audit of the kernel off.
const (
	Unit    = "osixia-atoll-audit.service"
	OffUnit = "osixia-atoll-audit-off.service"
	// Marker is written by osixia-atoll-agent while the option is on, in
	// its own directory: auditd starts with the computer, before the
	// services, and not only once osixia-atoll-agent runs.
	Marker = "/var/lib/osixia-atoll/agent/secure-journal-audit"
	// RulesPath is where the system of the ISO keeps Rules, in its /usr,
	// signed with it.
	RulesPath = "/usr/lib/osixia-atoll/audit.rules"
	// OffRulesPath is where it keeps OffRules.
	OffRulesPath = "/usr/lib/osixia-atoll/audit-off.rules"
)

// The keys of the rules (-k), what each one watches.
const (
	// The accounts and the authentication.
	KeyIdentity = "identity"
	// The configuration of Atoll, of systemd and of the modules.
	KeyConfig = "system-config"
	// The profiles of AppArmor.
	KeyAppArmor = "apparmor"
	// The keys of the disks, read as well as written.
	KeyDiskKeys = "disk-keys"
	// The configuration of auditd.
	KeyAudit = "audit"
	// The time set by hand, the time zone.
	KeyTime = "time"
	// Any other change in /etc.
	KeyEtc = "etc"
	// A module of the kernel loaded or removed.
	KeyModules = "modules"
	// A process that reads or writes another (ptrace), refused by Yama.
	KeyPtrace = "ptrace"
	// The direct access to the ports and the segments of the processor.
	KeyLowLevel = "low-level"
	// A program run as root from a session (auid set).
	KeyRootExec = "root-exec"
	// A mount or an unmount as root from a session.
	KeyMounts = "mounts"
)

// Keys are the keys of Rules.
var Keys = []string{KeyIdentity, KeyConfig, KeyAppArmor, KeyDiskKeys, KeyAudit, KeyTime, KeyEtc,
	KeyModules, KeyPtrace, KeyLowLevel, KeyRootExec, KeyMounts}

// Rules are the rules auditctl loads (-R), after BP-028 R73, kept short
// for their cost: what an investigation needs, rare on a computer at work.
// A watched file names its key in the first rule that matches it, the
// rest of /etc last. Not immutable (-e 1, not -e 2): the option is turned
// off without a restart. The system calls of 32 bits, which a program of
// 64 bits can make too, as well as those of 64. Left out, for their
// volume: the programs root runs and the mounts outside a session (every
// service, every sandbox of systemd), prctl, the files created or deleted
// elsewhere than in /etc; the time NTP corrects; the BPF programs systemd
// loads for each service.
const Rules = `-D
-b 8192
-f 1
-a always,exclude -F msgtype=BPF
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k identity
-w /etc/sudoers.d -p wa -k identity
-w /etc/nsswitch.conf -p wa -k identity
-w /etc/pam.d -p wa -k identity
-w /etc/osixia-atoll -p wa -k system-config
-w /etc/systemd -p wa -k system-config
-w /etc/modprobe.d -p wa -k system-config
-w /etc/modules-load.d -p wa -k system-config
-w /etc/apparmor.d -p wa -k apparmor
-w /etc/cryptsetup-keys.d -p rwa -k disk-keys
-w /etc/crypttab -p wa -k disk-keys
-w /etc/audit -p wa -k audit
-w /etc/localtime -p wa -k time
-w /etc -p wa -k etc
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -k modules
-a always,exit -F arch=b64 -S ptrace,process_vm_readv,process_vm_writev -k ptrace
-a always,exit -F arch=b32 -S ptrace,process_vm_readv,process_vm_writev -k ptrace
-a always,exit -F arch=b64 -S ioperm,iopl,modify_ldt -k low-level
-a always,exit -F arch=b32 -S ioperm,iopl,modify_ldt -k low-level
-a always,exit -F arch=b64 -S execve,execveat -F euid=0 -F auid!=unset -k root-exec
-a always,exit -F arch=b32 -S execve,execveat -F euid=0 -F auid!=unset -k root-exec
-a always,exit -F arch=b64 -S mount,umount2,move_mount,fsmount -F euid=0 -F auid!=unset -k mounts
-a always,exit -F arch=b32 -S mount,umount,umount2,move_mount,fsmount -F euid=0 -F auid!=unset -k mounts
-a always,exit -F arch=b64 -S settimeofday -k time
-a always,exit -F arch=b64 -S clock_settime -F a0=0x0 -k time
-a always,exit -F arch=b32 -S settimeofday,stime -k time
-a always,exit -F arch=b32 -S clock_settime,clock_settime64 -F a0=0x0 -k time
-e 1
`

// OffRules are what OffUnit loads once auditd stopped: no rule, the
// processes started afterwards without an audit context (no cost on their
// system calls), the audit of the kernel off.
const OffRules = `-D
-a never,task
-e 0
`
