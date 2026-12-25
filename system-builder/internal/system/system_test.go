package system

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/installmedia"
)

func TestPatchRules(t *testing.T) {
	rules := "configure_options = \\\n\t--with-libarchive \\\n\t--with-libsystemd \\\n\t--with-libmount \\\n"
	got, err := patchRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "\t--with-libsystemd \\\n\t--with-openssl \\\n\t--with-libmount") {
		t.Fatalf("not patched:\n%s", got)
	}
	again, err := patchRules(got)
	if err != nil || again != got {
		t.Fatalf("patching twice changed the rules: %v", err)
	}
	if _, err := patchRules("nothing"); err == nil {
		t.Fatal("rules without the anchor accepted")
	}
}

func TestChangelogEntry(t *testing.T) {
	version, entry, err := changelogEntry("ostree (2026.6-1) unstable; urgency=medium\n\n  * New upstream release\n")
	if err != nil {
		t.Fatal(err)
	}
	if version != "2026.6-1+osixia1" || !strings.HasPrefix(entry, "ostree (2026.6-1+osixia1) unstable; urgency=medium\n") {
		t.Fatalf("version %q, entry %q", version, entry)
	}
	if _, _, err := changelogEntry("ostree (2026.6-1+osixia1) unstable; urgency=medium\n"); err == nil {
		t.Fatal("an already rebuilt changelog accepted")
	}
}

func TestOSRelease(t *testing.T) {
	got := OSRelease("PRETTY_NAME=\"Debian\"\nIMAGE_VERSION=old\nID=debian\n", "2026.12.0")
	want := "PRETTY_NAME=\"Debian\"\nID=debian\nIMAGE_ID=osixia-atoll\nIMAGE_VERSION=2026.12.0\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

const hardenedArgs = "intel_iommu=on iommu=force iommu.strict=1 efi=disable_early_pci_dma nosmt=force mitigations=auto pti=on " +
	"init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none debugfs=off ipv6.disable=1"

func TestKernelCommandLine(t *testing.T) {
	if got := KernelCommandLine("b", ""); got != "rw ostree rd.shell=0 rd.emergency=reboot systemd.import_credentials=no androidboot.slot_suffix=_b quiet modprobe.blacklist=xhci_pci,xhci_pci_renesas,ehci_pci,ohci_pci,uhci_hcd usbcore.authorized_default=0 sysctl.kernel.sysrq=0 lockdown=confidentiality sysctl.kernel.yama.ptrace_scope=3 "+hardenedArgs {
		t.Fatal(got)
	}
	if got := KernelCommandLine("a", " console=ttyS0 "); !strings.HasSuffix(got, ",uhci_hcd usbcore.authorized_default=0 sysctl.kernel.sysrq=0 lockdown=confidentiality sysctl.kernel.yama.ptrace_scope=3 "+hardenedArgs+" console=ttyS0") {
		t.Fatal(got)
	}
	// Nothing of the EFI partition configures systemd (ARCHITECTURE.md
	// 6.0.1, « Rien de repris de la partition EFI »), in either slot.
	for _, slot := range []string{"a", "b"} {
		if !slices.Contains(strings.Fields(KernelCommandLine(slot, "")), "systemd.import_credentials=no") {
			t.Fatalf("slot %s: systemd imports the credentials of the EFI partition", slot)
		}
	}
	// The computer has no IPv6 stack (ARCHITECTURE.md 6.0.1).
	if !strings.Contains(" "+KernelCommandLine("a", "")+" ", " ipv6.disable=1 ") {
		t.Fatal("IPv6 left in the computer's kernel")
	}
}

func TestKey(t *testing.T) {
	secret, public, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	got, err := PublicFromSecret(secret + "\n")
	if err != nil || got != public {
		t.Fatalf("public %q, want %q (%v)", got, public, err)
	}
	if _, err := PublicFromSecret(public); err == nil {
		t.Fatal("a public key accepted as secret")
	}
	other, _, _ := NewKey()
	mixed := []byte(secret)
	copy(mixed[:40], other[:40])
	if _, err := PublicFromSecret(string(mixed)); err == nil {
		t.Fatal("a secret key with another public half accepted")
	}
}

func TestParseChroot(t *testing.T) {
	tree, dir, cmd, err := parseChroot([]string{"/w/builder", "/work", "--", "ostree", "--version"})
	if err != nil || tree != "/w/builder" || dir != "/work" || strings.Join(cmd, " ") != "ostree --version" {
		t.Fatalf("%q %q %q %v", tree, dir, cmd, err)
	}
	for _, bad := range [][]string{{"/t", "/", "--"}, {"t", "/", "--", "x"}, {"/t", "/", "x", "y"}} {
		if _, _, _, err := parseChroot(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestVersionPattern(t *testing.T) {
	for _, v := range []string{"2026.12.0", "1", "2026.12.0~rc1"} {
		if !installmedia.ValidVersion(v) {
			t.Fatalf("%q refused", v)
		}
	}
	for _, v := range []string{"", "v1", "1 2", "1/2", "../1"} {
		if installmedia.ValidVersion(v) {
			t.Fatalf("%q accepted", v)
		}
	}
}

func TestTreeFilesHaveNoBuildHost(t *testing.T) {
	files := treeFiles("PUB", "ID=debian\n")
	seen := map[string]string{}
	for _, f := range files {
		seen[f.Path] = f.Content
	}
	if seen["etc/hostname"] != "osixia-atoll\n" {
		t.Fatalf("hostname %q", seen["etc/hostname"])
	}
	if seen["usr/lib/osixia-atoll/system.ref"] != Ref+"\n" {
		t.Fatal("missing installed update branch")
	}
	if _, ok := seen["usr/lib/osixia-atoll/iso"]; !ok {
		t.Fatal("missing mark of our ISO")
	}
	if _, ok := seen["etc/resolv.conf"]; ok {
		t.Fatal("resolv.conf written")
	}
	if !strings.Contains(seen["etc/ostree/initramfs-root-binding.key"], "PUB") {
		t.Fatal("public key missing")
	}
}

func TestLibvirtSocketsReservedToRoot(t *testing.T) {
	files := treeFiles("PUB", "ID=debian\n")
	for _, unit := range []string{"libvirtd.socket", "libvirtd-ro.socket"} {
		path := "usr/lib/systemd/system/" + unit + ".d/osixia-atoll.conf"
		var content string
		for _, file := range files {
			if file.Path == path {
				content = file.Content
			}
		}
		if content != "[Socket]\nSocketUser=root\nSocketGroup=root\nSocketMode=0600\n" {
			t.Errorf("%s: missing or unsafe socket policy: %q", path, content)
		}
	}
}

func TestShutdownRestoresInstalledInitramfs(t *testing.T) {
	for _, file := range treeFiles("PUB", "ID=debian\n") {
		if file.Path != "usr/lib/systemd/system/dracut-shutdown.service.d/osixia-atoll.conf" {
			continue
		}
		for _, want := range []string{
			"WorkingDirectory=/run/initramfs\n",
			"ExecStop=\nExecStop=/usr/bin/3cpio --extract --force /usr/lib/modules/%v/initramfs.img\n",
		} {
			if !strings.Contains(file.Content, want) {
				t.Errorf("missing %q in %q", want, file.Content)
			}
		}
		return
	}
	t.Fatal("missing dracut shutdown configuration")
}

func TestComposefsRootDoesNotGrow(t *testing.T) {
	for _, file := range treeFiles("PUB", "ID=debian\n") {
		if file.Path == "etc/systemd/system/systemd-growfs-root.service" && file.Link == "/dev/null" {
			return
		}
	}
	t.Fatal("automatic resizing enabled on the read-only root")
}

func TestRunnerRedactsSecrets(t *testing.T) {
	var log strings.Builder
	r := &Runner{Root: true, Log: &log, Secrets: []string{"S3CRET"}}
	err := r.exec(context.Background(), []string{"false", "--sign=S3CRET"})
	if err == nil || strings.Contains(err.Error(), "S3CRET") || strings.Contains(log.String(), "S3CRET") {
		t.Fatalf("secret shown: %v / %q", err, log.String())
	}
}

func TestInstallCommandLine(t *testing.T) {
	h := strings.Repeat("ab", 32)
	if got := InstallCommandLine(h, ""); got != "roothash="+h+" systemd.volatile=overlay osixia-atoll.install osixia-atoll.organization="+strings.Repeat("0", 64)+" quiet" {
		t.Fatal(got)
	}
	if got := InstallCommandLine(h, " console=ttyS0 "); !strings.HasSuffix(got, "quiet console=ttyS0") {
		t.Fatal(got)
	}
}

func TestLibvirtUnit(t *testing.T) {
	for name, want := range map[string]bool{
		"libvirtd.service": true, "libvirt-guests.service": true, "virtlogd.socket": true, "virtqemud-ro.socket": true,
		"systemd-veritysetup@.service": false, "osixia-atoll-agent.service": false, "run-osixia\\x2datoll-vm.mount": false,
	} {
		if libvirtUnit(name) != want {
			t.Fatal(name)
		}
	}
}

// The sessions of our ISO: opened by PAM with pam_systemd, no code checked
// by PAM, no getty on the terminal of the window.
func TestSessionFiles(t *testing.T) {
	seen := map[string]treeFile{}
	for _, f := range treeFiles("PUB", "ID=debian\n") {
		seen[f.Path] = f
	}
	pam := seen["etc/pam.d/osixia-atoll"].Content
	for _, line := range []string{"auth     required pam_deny.so", "password required pam_deny.so", "session  required pam_systemd.so default-capability-bounding-set=~CAP_WAKE_ALARM"} {
		if !strings.Contains(pam, line+"\n") {
			t.Fatalf("PAM: %q missing", line)
		}
	}
	start := seen["usr/lib/systemd/system/"+StartUnit].Content
	for _, line := range []string{"User=osixia-atoll-start", "PAMName=osixia-atoll", "TTYPath=/dev/tty1", "XDG_SESSION_CLASS=greeter", "Conflicts=getty@tty1.service", "ConditionKernelCommandLine=!" + InstallFlag} {
		if !strings.Contains(start, line) {
			t.Fatalf("start window: %q missing", line)
		}
	}
	window := seen["usr/lib/systemd/system/"+InstallWindowUnit].Content
	for _, line := range []string{"User=osixia-atoll-start", "TTYPath=/dev/tty1", "ConditionKernelCommandLine=" + InstallFlag + "\n", "osixia-atoll-session --install"} {
		if !strings.Contains(window, line) {
			t.Fatalf("installation window: %q missing", line)
		}
	}
	if strings.Contains(window, "osixia-atoll-agent") || strings.Contains(window, "After=osixia-atoll-install") {
		t.Fatal("installation window waits for the agent or the installer")
	}
	session := seen["usr/lib/systemd/system/"+SessionUnit].Content
	for _, line := range []string{"User=%i", "PAMName=osixia-atoll", "TTYPath=/dev/tty2", "XDG_SESSION_CLASS=user", "CapabilityBoundingSet=\n"} {
		if !strings.Contains(session, line) {
			t.Fatalf("session: %q missing", line)
		}
	}
	if strings.Contains(session, "Restart=") {
		t.Fatal("the session of a person started again")
	}
	// systemd answers ENOSYS to openat2 under it: bwrap, the sandbox of
	// WebKit, does not start, nor the interface. The rest of the hardening
	// stays.
	for name, unit := range map[string]string{StartUnit: start, InstallWindowUnit: window, SessionUnit: session} {
		if strings.Contains(unit, "RestrictSUIDSGID") {
			t.Fatalf("%s: RestrictSUIDSGID= keeps WebKit from starting", name)
		}
		for _, line := range []string{"CapabilityBoundingSet=", "LockPersonality=yes", "SystemCallArchitectures=native", "UMask=0077"} {
			if !strings.Contains(unit, "\n"+line+"\n") {
				t.Fatalf("%s: %q missing", name, line)
			}
		}
	}
	if seen["etc/systemd/system/getty@tty1.service"].Link != "/dev/null" || seen["usr/lib/systemd/system/graphical.target.wants/"+StartUnit].Link == "" {
		t.Fatal("getty kept or window not started")
	}
}

func TestTrialTimeoutIsIndependent(t *testing.T) {
	units := map[string]string{}
	for _, f := range treeFiles("", "") {
		if name, ok := strings.CutPrefix(f.Path, "usr/lib/systemd/system/"); ok {
			units[name] = f.Content
		}
	}
	timer := units["osixia-atoll-boot-timeout.timer"]
	if !strings.Contains(timer, "OnBootSec=5min\n") || !strings.Contains(timer, "LoaderBootCountPath-") || strings.Contains(timer, "Requires=osixia-atoll-agent") {
		t.Fatal(timer)
	}
	bless := units["systemd-bless-boot.service.d/osixia-atoll.conf"]
	if !strings.Contains(bless, "Wants=osixia-atoll-boot-timeout.timer\n") || !strings.Contains(bless, "ExecStartPost=/usr/bin/systemctl --no-block stop osixia-atoll-boot-timeout.timer") {
		t.Fatal(bless)
	}
	if !strings.Contains(units["osixia-atoll-boot-timeout.service"], "SuccessAction=reboot-force") {
		t.Fatal("missing reboot")
	}
}

// The journal is kept across starts, in /var on root (ARCHITECTURE.md 13.2).
func TestJournaldPersistent(t *testing.T) {
	var found bool
	for _, f := range treeFiles("key", "") {
		if f == journaldConf {
			found = true
		}
	}
	if !found || !strings.HasPrefix(journaldConf.Path, "usr/lib/systemd/journald.conf.d/") || !strings.HasSuffix(journaldConf.Path, ".conf") {
		t.Fatal(journaldConf.Path)
	}
	if !strings.HasPrefix(journaldConf.Content, "[Journal]\n") || !strings.Contains(journaldConf.Content, "\nStorage=persistent\n") || !strings.Contains(journaldConf.Content, "\nSeal=yes\n") || !strings.Contains(journaldConf.Content, "\nMaxFileSec=1week\n") {
		t.Fatal(journaldConf.Content)
	}
}

// SysRq stays off once systemd has applied its defaults (ARCHITECTURE.md
// 6.0.1), with the settings of « Noyau durci ».
func TestKernelSysctl(t *testing.T) {
	var found bool
	for _, f := range treeFiles("key", "") {
		if f == kernelSysctl {
			found = true
		}
	}
	if !found {
		t.Fatal("no sysctl in the tree")
	}
	if !strings.HasPrefix(kernelSysctl.Path, "usr/lib/sysctl.d/") || kernelSysctl.Path <= "usr/lib/sysctl.d/50-default.conf" {
		t.Fatal(kernelSysctl.Path)
	}
	settings := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(kernelSysctl.Content, "\n"), "\n") {
		key, value, ok := strings.Cut(line, " = ")
		if !ok || settings[key] != "" {
			t.Fatalf("line %q", line)
		}
		settings[key] = value
	}
	for key, want := range map[string]string{
		"kernel.sysrq": "0", "kernel.yama.ptrace_scope": "3", "kernel.kptr_restrict": "2", "kernel.dmesg_restrict": "1",
		"kernel.perf_event_paranoid": "3", "kernel.unprivileged_bpf_disabled": "1", "net.core.bpf_jit_harden": "2",
		"kernel.kexec_load_disabled": "1", "fs.protected_fifos": "2", "fs.protected_regular": "2", "fs.suid_dumpable": "0",
		"net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.all.send_redirects": "0", "net.ipv4.conf.*.rp_filter": "1",
		"net.ipv4.tcp_syncookies": "1",
	} {
		if settings[key] != want {
			t.Errorf("%s = %q, want %q", key, settings[key], want)
		}
	}
	// Forwarding is osixia-atoll-agent's, for the way out of the firewall
	// VM; user namespaces stay for WebKit's sandbox.
	for key := range settings {
		if strings.HasPrefix(key, "net.ipv4.ip_forward") || strings.Contains(key, "userns") || strings.Contains(key, "user_namespaces") || strings.HasPrefix(key, "net.ipv6.") {
			t.Errorf("%s set", key)
		}
	}
}
