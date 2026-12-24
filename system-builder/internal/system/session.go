package system

// The sessions of our ISO (ARCHITECTURE.md 6.0.1): fixed system services,
// opened by PAM with pam_systemd, without a login screen nor a getty. The
// start window runs under its account, osixia-atoll-start, on the first
// virtual terminal; osixia-atoll-agent starts the session of the person,
// under her account, on the second, then stops the window once the session
// is on the screen. Neither chooses its account, its program nor its
// environment.
const (
	// StartUnit is the service of the start window.
	StartUnit = "osixia-atoll-start.service"
	// InstallWindowUnit is the window of the installation, on the system
	// of the installation alone: the start window's account, terminal and
	// session, the interface talking to osixia-atoll-install only.
	InstallWindowUnit = "osixia-atoll-install-window.service"
	// SessionUnit is the service of the session of a person, its instance
	// the number of her account.
	SessionUnit = "osixia-atoll-session@.service"
	// sessionProgram is the session of Osixia Atoll, installed by the
	// package osixia-atoll-session.
	sessionProgram = "/usr/libexec/osixia-atoll/osixia-atoll-session"
)

// pamSessions is the PAM service of both: nobody authenticates nor changes
// a password through it, the account and the code being checked by
// osixia-atoll-agent before; a session registered with logind, its audit
// identity set. Without CAP_WAKE_ALARM, that pam_systemd gives a regular
// account at a seat as ambient capability: bwrap, the sandbox of WebKit,
// refuses to start with a capability, and the interface with it.
const pamSessions = `# Osixia Atoll: the start window and the session of a person, opened by
# osixia-atoll-agent (ARCHITECTURE.md 6.0.1). No code is checked here.
auth     required pam_deny.so
account  required pam_permit.so
password required pam_deny.so
session  required pam_loginuid.so
session  optional pam_keyinit.so force revoke
session  required pam_systemd.so default-capability-bounding-set=~CAP_WAKE_ALARM
`

// sessionService is a session opened by PAM on the virtual terminal vt, of
// class class, running program as user, on an installed system.
func sessionService(description, user, vt, class, program, extra string) string {
	return sessionUnit(description, user, vt, class, program,
		"After=systemd-user-sessions.service osixia-atoll-agent.service plymouth-quit-wait.service\n"+
			// Wants, not Requires: a start again of the agent leaves the
			// session open.
			"Wants=osixia-atoll-agent.service\n"+
			// Not on the system of the installation.
			"ConditionKernelCommandLine=!"+InstallFlag+"\n"+extra)
}

// sessionUnit is a session opened by PAM, its ordering and conditions in
// unit.
func sessionUnit(description, user, vt, class, program, unit string) string {
	return "[Unit]\n" +
		"Description=" + description + "\n" +
		unit +
		"\n[Service]\n" +
		"User=" + user + "\n" +
		"PAMName=osixia-atoll\n" +
		"TTYPath=/dev/tty" + vt + "\n" +
		"TTYReset=yes\nTTYVHangup=yes\nTTYVTDisallocate=yes\n" +
		"StandardInput=tty-fail\nStandardOutput=journal\nStandardError=journal\n" +
		"UtmpIdentifier=tty" + vt + "\nUtmpMode=user\n" +
		"Environment=XDG_SESSION_TYPE=wayland XDG_SESSION_CLASS=" + class + " XDG_SEAT=seat0 XDG_VTNR=" + vt + "\n" +
		"WorkingDirectory=~\n" +
		// Hardened without a namespace of its own, so that the space a
		// vault mounts later is seen, nor a filter of the devices, which
		// would take the screens: no capability, even by a setuid program
		// (pam_systemd runs before); no other personality nor 32-bit calls
		// (ARCHITECTURE.md 10, « Services »). Not NoNewPrivileges=:
		// AppArmor would then refuse the interface and the viewer their own
		// profiles; nor RestrictNamespaces=, which WebKit's sandbox needs,
		// nor MemoryDenyWriteExecute=, its JavaScript compiler; nor
		// RestrictSUIDSGID=: systemd then answers ENOSYS to openat2, whose
		// flags seccomp cannot read, and bwrap, the sandbox of WebKit, does
		// not start without it. What it creates is its account's alone
		// (BP-028 R36): nothing of another account, an islet's, the guest
		// gateway's or the agent's, reads a file it makes, the agent
		// reading as root.
		"CapabilityBoundingSet=\nLockPersonality=yes\nSystemCallArchitectures=native\nUMask=0077\n" +
		"ExecStart=" + program + "\n"
}

// sessionFiles are the services, their PAM service, and no getty: logind
// starts none on another terminal, and the first is the window's.
func sessionFiles() []treeFile {
	return []treeFile{
		{Path: "etc/pam.d/osixia-atoll", Content: pamSessions},
		{Path: "usr/lib/systemd/system/" + StartUnit, Content: sessionService("Osixia Atoll start window", "osixia-atoll-start", "1", "greeter", sessionProgram+" --start",
			"Conflicts=getty@tty1.service\nAfter=getty@tty1.service\n") +
			// Started again if it ends, never once the agent stopped it.
			"Restart=always\nRestartSec=1\n"},
		{Path: "usr/lib/systemd/system/graphical.target.wants/" + StartUnit, Link: "../" + StartUnit},
		// On the system of the installation alone, beside
		// osixia-atoll-install, a oneshot not waited for: the window waits
		// for its socket.
		{Path: "usr/lib/systemd/system/" + InstallWindowUnit, Content: sessionUnit("Osixia Atoll installation window", "osixia-atoll-start", "1", "greeter", sessionProgram+" --install",
			"After=systemd-user-sessions.service plymouth-quit-wait.service\n"+
				"ConditionKernelCommandLine="+InstallFlag+"\n"+
				"Conflicts=getty@tty1.service\nAfter=getty@tty1.service\n") +
			"Restart=always\nRestartSec=1\n"},
		{Path: "usr/lib/systemd/system/graphical.target.wants/" + InstallWindowUnit, Link: "../" + InstallWindowUnit},
		// Its account given by osixia-atoll-agent alone, a person's
		// (30000 to 39999); started by root only.
		// Its temporary files in its own runtime directory, never in the
		// /tmp of every account (BP-028 R53): no namespace of its own
		// (sessionUnit), so no /tmp of its own.
		{Path: "usr/lib/systemd/system/" + SessionUnit, Content: sessionService("Osixia Atoll session of the account %i", "%i", "2", "user", sessionProgram, "") +
			"Environment=TMPDIR=/run/user/%i\n"},
		{Path: "etc/systemd/system/getty@tty1.service", Link: "/dev/null"},
		{Path: "usr/lib/systemd/logind.conf.d/osixia-atoll.conf", Content: "[Login]\nNAutoVTs=0\nReserveVT=0\n"},
	}
}
