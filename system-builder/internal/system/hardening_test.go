package system

import (
	"strings"
	"testing"
)

func hardenedTree(t *testing.T) map[string]treeFile {
	t.Helper()
	seen := map[string]treeFile{}
	for _, f := range treeFiles("PUB", "ID=debian\n") {
		if _, ok := seen[f.Path]; ok {
			t.Fatalf("%s written twice", f.Path)
		}
		seen[f.Path] = f
	}
	return seen
}

func TestHardenedMounts(t *testing.T) {
	seen := hardenedTree(t)
	lines := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(seen["etc/fstab"].Content), "\n") {
		f := strings.Fields(l)
		if len(f) != 6 {
			t.Fatalf("fstab: %q", l)
		}
		lines[f[1]] = f[3]
	}
	for where, options := range map[string][]string{
		"/efi":     {"nosuid", "nodev", "noexec", "umask=0077"},
		"/tmp":     {"nosuid", "nodev", "noexec", "mode=1777"},
		"/dev/shm": {"nosuid", "nodev", "noexec"},
		"/proc":    {"nosuid", "nodev", "noexec", "hidepid=invisible", "gid=60400"},
	} {
		have := strings.Split(lines[where], ",")
		for _, o := range options {
			if !strings.Contains(","+lines[where]+",", ","+o+",") {
				t.Errorf("%s: %s missing from %v", where, o, have)
			}
		}
	}
	unit := seen["usr/lib/systemd/system/"+varOptionsUnit].Content
	for _, line := range []string{"ExecStart=/usr/bin/mount -o remount,bind,nosuid,nodev,noexec /var\n",
		// The second mount OSTree keeps of the same directory.
		"ExecStart=/usr/bin/mount -o remount,bind,nosuid,nodev,noexec /sysroot/ostree/deploy/osixia-atoll/var\n",
		"RequiresMountsFor=/var /sysroot/ostree/deploy/osixia-atoll/var\n", "After=ostree-remount.service var.mount\n", "ConditionKernelCommandLine=!" + InstallFlag + "\n"} {
		if !strings.Contains(unit, line) {
			t.Errorf("/var: %q missing", line)
		}
	}
	if seen["usr/lib/systemd/system/local-fs.target.wants/"+varOptionsUnit].Link != "../"+varOptionsUnit {
		t.Error("/var options not started")
	}
	unit = seen["usr/lib/systemd/system/"+installMountsUnit].Content
	for _, line := range []string{"ExecStart=/usr/bin/mount -o bind,nosuid,nodev,noexec /var /var\n",
		"ExecStart=/usr/bin/mount -o remount,bind,nosuid,nodev,noexec /tmp\n", "ExecStart=/usr/bin/mount -o remount,bind,nosuid,nodev,noexec /dev/shm\n",
		"RequiresMountsFor=/tmp /dev/shm\n", "Before=local-fs.target\n", "ConditionKernelCommandLine=" + InstallFlag + "\n"} {
		if !strings.Contains(unit, line) {
			t.Errorf("mounts of the installation: %q missing", line)
		}
	}
	if seen["usr/lib/systemd/system/local-fs.target.wants/"+installMountsUnit].Link != "../"+installMountsUnit {
		t.Error("mounts of the installation not started")
	}
	for _, u := range procGroupUnits {
		if seen["usr/lib/systemd/system/"+u+".d/osixia-atoll-proc.conf"].Content != "[Service]\nSupplementaryGroups=osixia-atoll-proc\n" {
			t.Errorf("%s: not in the group of /proc", u)
		}
	}
}

func TestProcGroup(t *testing.T) {
	ok := "root:x:0:\nosixia-atoll-proc:x:60400:\n"
	if err := checkProcGroup(ok); err != nil {
		t.Fatal(err)
	}
	for name, group := range map[string]string{
		"missing":      "root:x:0:\n",
		"other number": "osixia-atoll-proc:x:999:\n",
		"taken":        ok + "other:x:60400:\n",
	} {
		if checkProcGroup(group) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHardenedServices(t *testing.T) {
	seen := hardenedTree(t)
	for _, u := range maskedUnits {
		if seen["etc/systemd/system/"+u].Link != "/dev/null" {
			t.Errorf("%s not masked", u)
		}
	}
	// Under hidepid, libvirtd refuses every connection of the agent without.
	if !strings.Contains(seen["etc/apparmor.d/local/usr.sbin.libvirtd"].Content, "\nptrace (read) peer=osixia-atoll-agent,\n") {
		t.Error("libvirtd cannot read who connects to it")
	}
	if !strings.Contains(seen["usr/lib/systemd/resolved.conf.d/90-osixia-atoll.conf"].Content, "LLMNR=no\nMulticastDNS=no\n") {
		t.Error("LLMNR or multicast DNS on")
	}
	if !strings.Contains(seen["usr/lib/systemd/system.conf.d/90-osixia-atoll.conf"].Content, "DefaultLimitCORE=0\n") {
		t.Error("core dumps allowed")
	}
	if !strings.Contains(kernelSysctl.Content, "\nkernel.core_pattern = |/bin/false\n") {
		t.Error("core pattern")
	}
	policy := seen["etc/dbus-1/system.d/osixia-atoll-reboot.conf"].Content
	for _, m := range []string{"SetRebootToBootLoaderEntry", "SetRebootToBootLoaderMenu", "SetRebootToFirmwareSetup", "SetRebootParameter"} {
		deny := `<deny send_destination="org.freedesktop.login1" send_interface="org.freedesktop.login1.Manager" send_member="` + m + `"/>`
		def, root, _ := strings.Cut(policy, `<policy user="root">`)
		if !strings.Contains(def, deny) || !strings.Contains(root, strings.Replace(deny, "<deny", "<allow", 1)) {
			t.Errorf("%s not kept for root", m)
		}
	}
	session := seen["usr/lib/systemd/system/"+SessionUnit].Content
	for _, line := range []string{"UMask=0077\n", "Environment=TMPDIR=/run/user/%i\n"} {
		if !strings.Contains(session, line) {
			t.Errorf("session: %q missing", line)
		}
	}
	steps := strings.Join(hardenSteps("/work/tree")[0], " ")
	for _, u := range maskedUnits {
		if !strings.Contains(steps, "-path *.wants/"+u) {
			t.Errorf("%s still enabled", u)
		}
	}
}

func TestTreeModes(t *testing.T) {
	if err := checkTreeModes("\n"); err != nil {
		t.Fatal(err)
	}
	if checkTreeModes("writable file /usr/share/x\n") == nil {
		t.Fatal("accepted")
	}
	command := strings.Join(treeModesCommand, " ")
	for _, part := range []string{"-nouser -o -nogroup", "-type d -perm -0002 ! -perm -1000", "-type f -perm -0002", "-path /proc"} {
		if !strings.Contains(command, part) {
			t.Errorf("%q missing", part)
		}
	}
}

func TestEnabledUnits(t *testing.T) {
	kept := "multi-user.target.wants/osixia-atoll-agent.service /usr/lib/systemd/system/osixia-atoll-agent.service\n" +
		"getty@tty1.service /dev/null\napt-daily.timer /dev/null\n"
	if err := checkEnabledUnits(kept); err != nil {
		t.Fatal(err)
	}
	for name, list := range map[string]string{
		"apt":       kept + "timers.target.wants/apt-daily.timer /usr/lib/systemd/system/apt-daily.timer\n",
		"new":       kept + "multi-user.target.wants/ssh.service /usr/lib/systemd/system/ssh.service\n",
		"malformed": "multi-user.target.wants/x.service\n",
	} {
		if checkEnabledUnits(list) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for path := range enabledUnitsKept {
		for _, u := range maskedUnits {
			if strings.HasSuffix(path, "/"+u) {
				t.Errorf("%s masked and kept", path)
			}
		}
	}
}

func TestTimeService(t *testing.T) {
	files := hardenedTree(t)
	if files["etc/systemd/system/chrony.service"].Link != "/dev/null" {
		t.Fatal("distribution time sources still enabled")
	}
	unit := files["usr/lib/systemd/system/osixia-atoll-time.service"].Content
	for _, line := range []string{"User=_chrony", "CapabilityBoundingSet=CAP_SYS_TIME", "/usr/sbin/chronyd -U -n -4", "/run/osixia-atoll/time/hosts:/etc/hosts", "/run/osixia-atoll/time/chrony.conf:/etc/chrony/chrony.conf", "/run/osixia-atoll/time/authority.pem:/etc/chrony/osixia-atoll-authority.pem", "time-nsswitch.conf:/etc/nsswitch.conf"} {
		if !strings.Contains(unit, line) {
			t.Fatal(line)
		}
	}
	if _, there := files["etc/chrony/osixia-atoll-authority.pem"]; !there {
		t.Fatal("nowhere to bind the certificate of the time servers")
	}
	if !strings.Contains(files["usr/lib/osixia-atoll/time-nsswitch.conf"].Content, "hosts: files\n") {
		t.Fatal("second DNS lookup possible")
	}
}
