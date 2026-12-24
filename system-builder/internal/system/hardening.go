package system

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The hardening of the system of our ISO beside its kernel (ARCHITECTURE.md
// 6.0.1, « Système durci »; BP-028 R28, R36, R53 to R55, R62, R63; PA-114
// 3.5.1): mount options, the units it starts, the methods of logind kept
// for root, no core dump, no Ctrl+Alt+Del, and the checks of the tree.

// procGroup may see every process in /proc, which hidepid hides from any
// other account: logind and polkit, which look up the process that calls
// them, and osixia-atoll-agent, which reads the QEMU of the islets and has
// no CAP_SYS_PTRACE. A fixed number, given to the mount of /proc before
// any account is read: outside the range Debian allocates dynamically
// (100 to 999), the persons' (30000 to 39999) and systemd's dynamic users
// (61184 to 65519); the build refuses a tree where another group has it.
const (
	procGroup    = "osixia-atoll-proc"
	procGroupGID = 60400
)

// procGroupUnits are the services given procGroup.
var procGroupUnits = []string{"systemd-logind.service", "polkit.service", "osixia-atoll-agent.service"}

// fstab is the /etc/fstab of the installed system: the EFI partition at
// /efi, where systemd-bless-boot confirms the entry (OSTree takes /boot);
// /tmp in memory, as systemd mounts it, nothing executed from it, nor from
// /dev/shm; /proc where each account sees its own processes alone, but
// procGroup. systemd-remount-fs applies those of /dev/shm and /proc, which
// systemd mounts before reading fstab. The system of the installation has
// none (iso.go).
var fstab = "/dev/disk/by-designator/esp /efi vfat umask=0077,nosuid,nodev,noexec,nofail 0 2\n" +
	"tmpfs /tmp tmpfs mode=1777,strictatime,nosuid,nodev,noexec,size=50%,nr_inodes=1m 0 0\n" +
	"tmpfs /dev/shm tmpfs nosuid,nodev,noexec 0 0\n" +
	"proc /proc proc nosuid,nodev,noexec,hidepid=invisible,gid=" + strconv.Itoa(procGroupGID) + " 0 0\n"

// varOptionsUnit mounts /var again without devices, setuid programs nor
// programs at all: OSTree binds it from the deployment's stateroot before
// systemd reads fstab, and ostree-remount.service remounts it writable,
// which would take the options back; so after it.
const varOptionsUnit = "osixia-atoll-var-options.service"

// varStateroot is that same directory where OSTree keeps it, under the
// partition itself, and through the link /ostree: a mount of its own, whose
// options are not those of /var, and whose tmp every account can write.
const varStateroot = "/sysroot/ostree/deploy/" + OS + "/var"

// installMountsUnit gives the same options in the system of the
// installation, which has no fstab, to what every account can write: /var, a
// directory of the overlay in memory, mounted on itself, /tmp and /dev/shm,
// which systemd mounts without noexec.
const installMountsUnit = "osixia-atoll-install-mounts.service"

// maskedUnits are what the system never runs: apt, which the computer never
// runs (ARCHITECTURE.md 13.3), its timers fetching lists for nothing; the
// checks of ext4 under LVM, of which there is none; Ctrl+Alt+Del, which
// would restart the computer from a console; the random seed of systemd-boot,
// which it would write, unsigned, on the EFI partition: neither the installer
// nor bootctl update writes one, and systemd-boot alone renews only one that
// is there already; Debian's audit, which would turn on whatever the option
// of the secure journal (audit.go); libvirt-guests, which would ask every VM
// to stop, up to 5 minutes, while osixia-atoll-agent, which alone decides of
// it, cuts the islets and closes the vault (ARCHITECTURE.md 11.1.2); the
// watch of /dev for a TPM, which Debian starts in a container alone.
var maskedUnits = []string{"chrony.service", "apt-daily.timer", "apt-daily-upgrade.timer", "e2scrub_all.timer", "e2scrub_reap.service", "ctrl-alt-del.target",
	"systemd-boot-random-seed.service", "auditd.service", "audit-rules.service", "libvirt-guests.service", "tpm-udev.path"}

// rebootBusPolicy keeps for root the methods of logind that choose the next
// start: the session, an active one, could otherwise start the previous
// boot location, so an older version, or the firmware's setup.
const rebootBusPolicy = `<busconfig>
  <policy context="default">
    <deny send_destination="org.freedesktop.login1" send_interface="org.freedesktop.login1.Manager" send_member="SetRebootToBootLoaderEntry"/>
    <deny send_destination="org.freedesktop.login1" send_interface="org.freedesktop.login1.Manager" send_member="SetRebootToBootLoaderMenu"/>
    <deny send_destination="org.freedesktop.login1" send_interface="org.freedesktop.login1.Manager" send_member="SetRebootToFirmwareSetup"/>
    <deny send_destination="org.freedesktop.login1" send_interface="org.freedesktop.login1.Manager" send_member="SetRebootParameter"/>
  </policy>
  <policy user="root">
    <allow send_destination="org.freedesktop.login1" send_interface="org.freedesktop.login1.Manager" send_member="SetRebootToBootLoaderEntry"/>
    <allow send_destination="org.freedesktop.login1" send_interface="org.freedesktop.login1.Manager" send_member="SetRebootToBootLoaderMenu"/>
    <allow send_destination="org.freedesktop.login1" send_interface="org.freedesktop.login1.Manager" send_member="SetRebootToFirmwareSetup"/>
    <allow send_destination="org.freedesktop.login1" send_interface="org.freedesktop.login1.Manager" send_member="SetRebootParameter"/>
  </policy>
</busconfig>
`

// libvirtdProfile adds to the AppArmor profile of libvirtd, in enforce mode,
// the reading of the processes of osixia-atoll-agent: libvirtd reads the start
// time of whoever connects, virsh under the profile of the agent, and
// hidepid in /proc makes it ask for the right to trace, reading only.
var libvirtdProfile = treeFile{Path: "etc/apparmor.d/local/usr.sbin.libvirtd",
	Content: "# Osixia Atoll: libvirtd reads who connects to it (/proc under hidepid).\nptrace (read) peer=osixia-atoll-agent,\n"}

// hardenedFiles are the files of the hardening in the tree.
func hardenedFiles() []treeFile {
	files := []treeFile{
		{Path: "etc/fstab", Content: fstab},
		{Path: "usr/lib/systemd/system/osixia-atoll-time.service", Content: timeService},
		// Where the unit binds the certificate of the time servers.
		{Path: "etc/chrony/osixia-atoll-authority.pem", Content: "# Given by osixia-atoll-agent.\n"},
		{Path: "usr/lib/osixia-atoll/time-nsswitch.conf", Content: "passwd: files\ngroup: files\nhosts: files\n"},
		{Path: "usr/lib/sysusers.d/" + procGroup + ".conf", Content: fmt.Sprintf("g %s %d\n", procGroup, procGroupGID)},
		{Path: "usr/lib/systemd/system/" + varOptionsUnit, Content: "[Unit]\n" +
			"Description=Mount /var without devices, setuid programs nor programs\n" +
			"DefaultDependencies=no\nRequiresMountsFor=/var " + varStateroot + "\n" +
			"After=ostree-remount.service var.mount\nBefore=local-fs.target\n" +
			"ConditionKernelCommandLine=ostree\nConditionKernelCommandLine=!" + InstallFlag + "\n\n" +
			"[Service]\nType=oneshot\nRemainAfterExit=yes\n" +
			"ExecStart=/usr/bin/mount -o remount,bind,nosuid,nodev,noexec /var\n" +
			"ExecStart=/usr/bin/mount -o remount,bind,nosuid,nodev,noexec " + varStateroot + "\n"},
		{Path: "usr/lib/systemd/system/local-fs.target.wants/" + varOptionsUnit, Link: "../" + varOptionsUnit},
		{Path: "usr/lib/systemd/system/" + installMountsUnit, Content: "[Unit]\n" +
			"Description=Mount what every account writes, in the installation, without devices, setuid programs nor programs\n" +
			"DefaultDependencies=no\nRequiresMountsFor=/tmp /dev/shm\nAfter=systemd-remount-fs.service\nBefore=local-fs.target\n" +
			"ConditionKernelCommandLine=" + InstallFlag + "\n\n" +
			"[Service]\nType=oneshot\nRemainAfterExit=yes\n" +
			"ExecStart=/usr/bin/mount -o bind,nosuid,nodev,noexec /var /var\n" +
			"ExecStart=/usr/bin/mount -o remount,bind,nosuid,nodev,noexec /tmp\n" +
			"ExecStart=/usr/bin/mount -o remount,bind,nosuid,nodev,noexec /dev/shm\n"},
		{Path: "usr/lib/systemd/system/local-fs.target.wants/" + installMountsUnit, Link: "../" + installMountsUnit},
		// No name resolution by LLMNR nor multicast DNS on the computer's
		// links, which answer and ask on the local network.
		{Path: "usr/lib/systemd/resolved.conf.d/90-osixia-atoll.conf", Content: "[Resolve]\nLLMNR=no\nMulticastDNS=no\n"},
		// No core dump of any program (kernelSysctl sends them nowhere),
		// and Ctrl+Alt+Del pressed many times acts no more than once.
		{Path: "usr/lib/systemd/system.conf.d/90-osixia-atoll.conf", Content: "[Manager]\nDefaultLimitCORE=0\nCtrlAltDelBurstAction=none\n"},
		{Path: "etc/dbus-1/system.d/osixia-atoll-reboot.conf", Content: rebootBusPolicy},
		libvirtdProfile,
	}
	for _, u := range procGroupUnits {
		files = append(files, treeFile{Path: "usr/lib/systemd/system/" + u + ".d/osixia-atoll-proc.conf", Content: "[Service]\nSupplementaryGroups=" + procGroup + "\n"})
	}
	for _, u := range maskedUnits {
		files = append(files, treeFile{Path: "etc/systemd/system/" + u, Link: "/dev/null"})
	}
	return files
}

// hardenSteps, in the tree before its checks: procGroup made with its
// number (systemd-sysusers.service runs only after an update of /usr,
// which OSTree's never is), the links that enable maskedUnits taken off,
// and the sources of apt, which the computer never runs.
func hardenSteps(tree string) [][]string {
	find := []string{"find", filepath.Join(tree, "etc/systemd/system"), "-type", "l", "(", "-false"}
	for _, u := range maskedUnits {
		find = append(find, "-o", "-path", "*.wants/"+u)
	}
	return [][]string{
		append(find, ")", "-delete"),
		{"rm", "-f", filepath.Join(tree, "etc/apt/sources.list")},
	}
}

// sysusersCommand makes procGroup, run in the tree.
var sysusersCommand = []string{"systemd-sysusers", "/usr/lib/sysusers.d/" + procGroup + ".conf"}

// checkProcGroup refuses an /etc/group where procGroup does not have its
// number, or another group has it.
func checkProcGroup(group string) error {
	found := false
	for line := range strings.SplitSeq(group, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 3 {
			continue
		}
		gid := fields[2] == strconv.Itoa(procGroupGID)
		if fields[0] == procGroup {
			if !gid {
				return fmt.Errorf("group %s has %s, not %d", procGroup, fields[2], procGroupGID)
			}
			found = true
		} else if gid {
			return fmt.Errorf("group %s has the number of %s (%d)", fields[0], procGroup, procGroupGID)
		}
	}
	if !found {
		return fmt.Errorf("group %s missing from the tree", procGroup)
	}
	return nil
}

// treeModesCommand lists, run at the root of the tree, on its file system
// alone and outside the mount points of the chroot, the files and
// directories without owner or group, the directories anyone writes in
// without the sticky bit, and the files anyone writes (BP-028 R53 to R55).
var treeModesCommand = []string{"find", "/", "-xdev",
	"(", "-path", "/dev", "-o", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/run", ")", "-prune",
	"-o", "(", "-nouser", "-o", "-nogroup", ")", "-printf", "no owner %p\n",
	"-o", "-type", "d", "-perm", "-0002", "!", "-perm", "-1000", "-printf", "writable directory %p\n",
	"-o", "-type", "f", "-perm", "-0002", "-printf", "writable file %p\n"}

// checkTreeModes refuses any line of treeModesCommand.
func checkTreeModes(list string) error {
	if list = strings.TrimSpace(list); list != "" {
		return fmt.Errorf("files of the tree without owner or open to anyone (hardening.go): %s", strings.ReplaceAll(list, "\n", ", "))
	}
	return nil
}

// enabledUnitsCommand lists, run at the root of the tree, the links of
// /etc/systemd/system: the units the packages enable, and their aliases.
var enabledUnitsCommand = []string{"find", "/etc/systemd/system", "-type", "l", "-printf", "%P %l\n"}

// enabledUnitsKept are the units of /etc/systemd/system the system may
// enable, and why; those of /usr/lib/systemd/system, static, are those of
// systemd and of the units written here (BP-028 R62).
var enabledUnitsKept = map[string]string{
	// The getty of the first terminal, masked (session.go), and the alias
	// of the getty, which logind starts on no terminal (NAutoVTs=0).
	"getty.target.wants/getty@tty1.service": "masked",
	"autovt@.service":                       "alias, never started",
	// OSTree: /sysroot and /var writable.
	"local-fs.target.wants/ostree-remount.service": "ostree",
	"multi-user.target.wants/remote-fs.target":     "systemd, empty",
	"multi-user.target.wants/machines.target":      "systemd, the VMs of libvirt",
	// The kernel's last messages, kept in the firmware, moved to the journal.
	"sysinit.target.wants/systemd-pstore.service": "systemd",
	// systemd-boot and its confirmation of the entry.
	"sysinit.target.wants/systemd-boot-update.service":             "systemd-boot",
	"sysinit.target.wants/systemd-boot-clear-sysfail.service":      "systemd-boot",
	"sockets.target.wants/systemd-sysupdate-notify-bootctl.socket": "systemd-boot",
	// libvirt, its logs and its socket, restricted (libvirtSocketPolicy).
	"multi-user.target.wants/libvirtd.service":        "libvirt",
	"sockets.target.wants/libvirtd.socket":            "libvirt",
	"sockets.target.wants/libvirtd-ro.socket":         "libvirt",
	"sockets.target.wants/libvirtd-admin.socket":      "libvirt",
	"multi-user.target.wants/virtlogd.service":        "libvirt",
	"sockets.target.wants/virtlogd.socket":            "libvirt",
	"sockets.target.wants/virtlogd-admin.socket":      "libvirt",
	"sockets.target.wants/polkit-agent-helper.socket": "polkit",
	// AppArmor's profiles, loaded at the start.
	"sysinit.target.wants/apparmor.service": "apparmor",
	// The name servers and the clock of the computer.
	"sysinit.target.wants/systemd-resolved.service":        "systemd-resolved",
	"dbus-org.freedesktop.resolve1.service":                "systemd-resolved",
	"sockets.target.wants/systemd-resolved-varlink.socket": "systemd-resolved",
	"sockets.target.wants/systemd-resolved-monitor.socket": "systemd-resolved",
	"chronyd.service": "chrony", // alias of the masked distribution service
	// The battery and the energy profiles the bar shows.
	"graphical.target.wants/upower.service":                "upower",
	"graphical.target.wants/power-profiles-daemon.service": "power-profiles-daemon",
	// The journal of libvirt rotated; the database of dpkg saved; free
	// blocks given back where the disk allows it.
	"timers.target.wants/logrotate.timer":      "logrotate",
	"timers.target.wants/dpkg-db-backup.timer": "dpkg",
	"timers.target.wants/fstrim.timer":         "util-linux",
	// Atoll.
	"multi-user.target.wants/osixia-atoll-agent.service":         "Atoll",
	"multi-user.target.wants/osixia-atoll-install.service":       "Atoll, the system of the installation alone",
	"multi-user.target.wants/osixia-atoll-guest-gateway.service": "Atoll",
	"sockets.target.wants/osixia-atoll-guest-gateway.socket":     "Atoll",
	"sockets.target.wants/osixia-atoll-vault.socket":             "Atoll",
}

// checkEnabledUnits refuses a list of enabledUnitsCommand with a link that
// is not a mask (to /dev/null) nor one of enabledUnitsKept.
func checkEnabledUnits(list string) error {
	var unexpected []string
	for line := range strings.SplitSeq(strings.TrimSpace(list), "\n") {
		if line == "" {
			continue
		}
		path, target, ok := strings.Cut(line, " ")
		if !ok {
			return fmt.Errorf("enabled units: unexpected line %q", line)
		}
		if target == "/dev/null" {
			continue
		}
		if _, ok := enabledUnitsKept[path]; !ok {
			unexpected = append(unexpected, path)
		}
	}
	slices.Sort(unexpected)
	if len(unexpected) > 0 {
		return fmt.Errorf("units enabled in the tree, not expected (hardening.go): %s", strings.Join(unexpected, ", "))
	}
	return nil
}

// hardenTree runs hardenSteps and sysusersCommand, then refuses a tree
// that checkProcGroup, checkTreeModes or checkEnabledUnits refuses.
func hardenTree(ctx context.Context, r *Runner, tree string) error {
	for _, s := range hardenSteps(tree) {
		if err := r.Run(ctx, s...); err != nil {
			return err
		}
	}
	if err := r.Chroot(ctx, tree, sysusersCommand...); err != nil {
		return err
	}
	group, err := os.ReadFile(filepath.Join(tree, "etc/group"))
	if err != nil {
		return err
	}
	if err := checkProcGroup(string(group)); err != nil {
		return err
	}
	modes, err := r.Output(ctx, tree, treeModesCommand...)
	if err != nil {
		return err
	}
	if err := checkTreeModes(modes); err != nil {
		return err
	}
	units, err := r.Output(ctx, tree, enabledUnitsCommand...)
	if err != nil {
		return err
	}
	return checkEnabledUnits(units)
}
