package system

// The erasing of the computer (ARCHITECTURE.md 6.0, « Effacer cet
// ordinateur »), on our ISO alone. osixia-atoll-agent starts eraseUnit,
// which keeps the plan in root; its stop, after that of dracut-shutdown,
// puts osixia-atoll-erase in the place of dracut's last program, which
// systemd runs once the disks are unmounted. A start that finds a plan goes
// straight there, before the disks of the crypttab and data are opened
// (eraseResumeUnit): failed, it turns the computer off all the same, data
// never opened.
const (
	eraseUnit       = "osixia-atoll-erase.service"
	eraseResumeUnit = "osixia-atoll-erase-resume.service"
	eraseProgram    = "/usr/libexec/osixia-atoll/osixia-atoll-erase"
	erasePlan       = "/var/lib/osixia-atoll-erase/plan.json"
)

func eraseFiles() []treeFile {
	const hardened = "UMask=0077\nNoNewPrivileges=yes\n" +
		"PrivateNetwork=yes\nRestrictAddressFamilies=AF_UNIX\n" +
		"RestrictRealtime=yes\nRestrictNamespaces=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nSystemCallArchitectures=native\n" +
		"SystemCallFilter=~@mount @module @raw-io @reboot @swap @clock @cpu-emulation @debug @obsolete\nSystemCallErrorNumber=EPERM\n"
	return []treeFile{
		{Path: "usr/lib/systemd/system/" + eraseUnit, Content: "[Unit]\n" +
			"Description=Erase this computer once it stops\n" +
			"ConditionKernelCommandLine=!" + InstallFlag + "\n" +
			// Stopped after it.
			"Before=dracut-shutdown.service\n" +
			"RequiresMountsFor=/var/lib /sysroot\n\n" +
			"[Service]\nType=oneshot\nRemainAfterExit=yes\n" +
			"ExecStart=" + eraseProgram + " --prepare\nExecStop=" + eraseProgram + " --arm\n" +
			"TimeoutStartSec=25s\nCapabilityBoundingSet=CAP_DAC_OVERRIDE\n" +
			"ProtectSystem=strict\nReadWritePaths=/var/lib /run\nProtectHome=yes\nAppArmorProfile=-osixia-atoll-erase\n" + hardened},
		{Path: "usr/lib/systemd/system/" + eraseResumeUnit, Content: "[Unit]\n" +
			"Description=Take up the erasing of this computer\n" +
			"DefaultDependencies=no\nRequiresMountsFor=/var/lib\n" +
			"ConditionKernelCommandLine=!" + InstallFlag + "\n" +
			"ConditionPathExists=" + erasePlan + "\n" +
			"Wants=cryptsetup-pre.target\n" +
			`Before=cryptsetup-pre.target cryptsetup.target var-lib-osixia\x2datoll.mount local-fs.target` + "\n" +
			"FailureAction=poweroff-force\n\n" +
			// No AppArmorProfile=: the profiles are loaded after local-fs.target.
			// It does not end: the computer turns off under it.
			"[Service]\nType=oneshot\nExecStart=" + eraseProgram + " --resume\nTimeoutStartSec=2min\nStandardError=journal+console\n" +
			"CapabilityBoundingSet=CAP_DAC_OVERRIDE\n" + hardened},
		{Path: "usr/lib/systemd/system/local-fs.target.requires/" + eraseResumeUnit, Link: "../" + eraseResumeUnit},
	}
}
