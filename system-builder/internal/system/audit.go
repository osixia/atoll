package system

import "github.com/osixia/atoll/contracts/systemaudit"

// auditFiles are the audit of the kernel of the secure journal
// (contracts/systemaudit, ARCHITECTURE.md 13.2, « Journal sécurisé »): off
// with the option, nothing runs and the audit of the kernel is never
// turned on (no audit= on the command line, journald's Audit=keep); on,
// auditd from the start of the computer with its rules, its records also
// in journald, where the copy for the MDM reads them.
func auditFiles() []treeFile {
	return []treeFile{
		{Path: systemaudit.RulesPath[1:], Content: systemaudit.Rules},
		{Path: systemaudit.OffRulesPath[1:], Content: systemaudit.OffRules},
		// The units of Debian never start: ours alone decide.
		{Path: "etc/systemd/system/auditd.service", Link: "/dev/null"},
		{Path: "etc/systemd/system/audit-rules.service", Link: "/dev/null"},
		// journald reads the records of the kernel by its audit socket,
		// given at its start: the kernel alone writes there, its records
		// marked _TRANSPORT=audit. Without the audit on, it carries
		// nothing but the denials of AppArmor, which the kernel writes in
		// its log too.
		{Path: "usr/lib/systemd/system/systemd-journald.service.wants/systemd-journald-audit.socket", Link: "../systemd-journald-audit.socket"},
		// auditd while osixia-atoll-agent keeps the marker of the option:
		// from the start, before sysinit.target as Debian's unit, so that
		// the services started after it are followed; started by
		// osixia-atoll-agent when the option is turned on. auditd turns the
		// audit on, its rules loaded as it starts; stopped, it turns the
		// audit off, its rules left until the end of the shutdown. Its
		// failure starts it again, the rules kept by the kernel meanwhile.
		// The hardening of Debian's unit, without a namespace of its own:
		// auditctl gives the kernel the paths to watch as it sees them.
		{Path: "usr/lib/systemd/system/" + systemaudit.Unit, Content: "[Unit]\n" +
			"Description=Audit of the kernel for the secure journal of Osixia Atoll\n" +
			"Documentation=man:auditd(8)\n" +
			"DefaultDependencies=no\n" +
			"After=local-fs.target systemd-tmpfiles-setup.service systemd-journald.service\n" +
			"Before=sysinit.target shutdown.target\n" +
			"Conflicts=shutdown.target\n" +
			"ConditionPathExists=" + systemaudit.Marker + "\n" +
			"ConditionKernelCommandLine=!" + InstallFlag + "\n\n" +
			"[Service]\nType=simple\nExecStart=/usr/sbin/auditd -n\n" +
			"ExecStartPost=/usr/sbin/auditctl -R " + systemaudit.RulesPath + "\n" +
			"Restart=on-failure\nRestartPreventExitStatus=2 4 6\nKillMode=mixed\n" +
			"NoNewPrivileges=yes\nMemoryDenyWriteExecute=yes\nLockPersonality=yes\nRestrictRealtime=yes\n"},
		{Path: "usr/lib/systemd/system/sysinit.target.wants/" + systemaudit.Unit, Link: "../" + systemaudit.Unit},
		// The option turned off: auditd stopped first (Conflicts), then no
		// rule, the processes started afterwards without the cost of the
		// audit, the audit off, until the next start.
		{Path: "usr/lib/systemd/system/" + systemaudit.OffUnit, Content: "[Unit]\n" +
			"Description=Turn off the audit of the kernel of Osixia Atoll\n" +
			"Conflicts=" + systemaudit.Unit + "\nAfter=" + systemaudit.Unit + "\n" +
			"ConditionKernelCommandLine=!" + InstallFlag + "\n\n" +
			"[Service]\nType=oneshot\nExecStart=/usr/sbin/auditctl -R " + systemaudit.OffRulesPath + "\n"},
	}
}
