package system

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// The loading of kernel modules, locked once the computer has started
// (ARCHITECTURE.md 6.0.1, « Noyau durci »): systemd-modules-load loads
// bootModules and the modules of bootModuleDirs, kvmFiles the KVM of the
// processor, udev the drivers of the
// hardware found, osixia-atoll-agent --hold-usb the USB host drivers of the
// controllers the computer keeps (ARCHITECTURE.md 11.6.2), and the drivers
// of the sound cards that appear late, at most 30 seconds; then
// modulesLockUnit sets kernel.modules_disabled, which nothing lowers until
// the next start, before osixia-atoll-agent and the start window. On the
// installed system only: the system of the installation does not lock.

// bootModules are the modules Atoll uses after the start, which nothing
// could load once the lock is set: each must be in the tree, a module or
// part of the kernel, or the build stops. osixia-atoll-agent reads them,
// with those of processorModules, from neededModulesPath and never lets the
// administrator forbid one of them (ARCHITECTURE.md 10, « Modules Linux »).
// One that finds no hardware must say so by ENODEV (aesni_intel, efivarfs),
// which systemd-modules-load lets pass: any other error fails it at every
// start. Never the USB host drivers (HostUSBDrivers), which load only
// once the controllers of the USB VM are kept from them, nor hci_vhci and
// vhci_hcd: the computer of our ISO never holds the Bluetooth nor borrows a
// device, and their list is in the package of the added session
// (osixia-atoll-desktop) alone.
var bootModules = []string{
	// The VMs: KVM, its part for the processor apart (processorModules);
	// the controllers and cards of the
	// system VMs given by VFIO; virtio-net and vsock in the kernel (vhost),
	// libvirt and QEMU opening /dev/vhost-net and /dev/vhost-vsock; the TAP
	// links of every VM.
	"kvm", "vfio", "vfio_pci", "vfio_iommu_type1", "vhost_net", "vhost_vsock", "tun",
	// The rules of the computer (package vpn, uplinkRules): nftables, its
	// connection tracking, the NAT chain, masquerade, limit and log, whose
	// logger nft_log asks only when a rule logs.
	"nf_tables", "nft_ct", "nft_chain_nat", "nft_masq", "nft_limit", "nft_log", "nf_log_syslog",
	// The links of the firewall VM and the cards relayed to the network VM
	// (ARCHITECTURE.md 11.6.3): tc ingress, matchall and mirred.
	"sch_ingress", "cls_matchall", "act_mirred",
	// The vaults and the working copies of the exports: a file on a loop
	// device, dm-crypt in AES-XTS, cryptsetup decrypting the keyslots through
	// AF_ALG; dm-integrity of root and data.
	"loop", "dm_mod", "dm_crypt", "dm_integrity", "xts", "aesni_intel", "af_alg", "algif_skcipher",
	// The file systems: ext4 of root, data and the vaults; erofs and overlay
	// of composefs; the EFI partition (vfat, its code page and character
	// set) and the EFI variables, which osixia-atoll-agent writes (dbx, db).
	"ext4", "erofs", "overlay", "vfat", "nls_cp437", "nls_ascii", "efivarfs",
	// Input: the keyboards and mice of the USB VM given to the computer
	// (uinput, read through evdev); the FIDO function of a security key
	// (uhid, then hid_generic and hidraw); a touchpad on I2C, whose HID
	// device may appear once udev has settled; a keyboard on a USB
	// controller the computer keeps (usbhid).
	"uinput", "evdev", "uhid", "hid", "hid_generic", "hid_multitouch", "i2c_hid_acpi", "usbhid",
	// A screen on USB-C, whose DisplayPort mode appears when it is plugged.
	"typec_displayport",
}

// processorModules are the parts of KVM for one processor, each with the
// flag of /proc/cpuinfo of the processors it runs on: both in the tree, one
// loaded. The other refuses to load by EOPNOTSUPP, which would fail
// systemd-modules-load at every start. The kernel clears the flag when the
// firmware turns the virtualization off: neither loads then, which is no
// failure.
var processorModules = []struct{ Module, Flag, Unit string }{
	{"kvm_intel", "vmx", "osixia-atoll-kvm-intel.service"},
	{"kvm_amd", "svm", "osixia-atoll-kvm-amd.service"},
}

// bootModuleDirs are directories of the tree's modules loaded whole: the
// codecs of HDA sound, which snd_hda_intel asks for from a work of its own,
// often after udev has settled (waiting for the graphics driver for HDMI);
// inert without their codec. Their names change from one kernel to the
// next, their directory less: one found empty stops the build.
var bootModuleDirs = []string{"kernel/sound/hda/codecs/"}

// bootModulesPath is the list systemd-modules-load reads, in the tree
// signed with the rest. In /etc: dracut copies the lists of
// /usr/lib/modules-load.d, and their modules, into the initramfs, which
// stays limited to opening root (ARCHITECTURE.md 6.0.1).
const bootModulesPath = "etc/modules-load.d/osixia-atoll-iso.conf"

// neededModulesPath is the list osixia-atoll-agent and the interface read,
// of the modules never forbidden: those of bootModulesPath and
// processorModules.
const neededModulesPath = "usr/lib/osixia-atoll/needed-modules.conf"

// moduleKey is the name of a module as the kernel compares it.
func moduleKey(name string) string { return strings.ReplaceAll(name, "-", "_") }

// moduleName is the name of the module of a path of modules.dep or
// modules.builtin (kernel/drivers/hid/hid-generic.ko), by moduleKey.
func moduleName(p string) string {
	return moduleKey(strings.TrimSuffix(path.Base(strings.TrimSuffix(strings.TrimSpace(p), ":")), ".ko"))
}

// bootModulesFiles are the list systemd-modules-load loads and the one of
// the modules never forbidden, for the kernel whose modules are in dir
// (usr/lib/modules/<version>): each of bootModules, and of processorModules
// for the second, which must be there, then those of bootModuleDirs.
func bootModulesFiles(dir string) ([]treeFile, error) {
	present := map[string]bool{}
	var family []string
	dep, err := os.Open(filepath.Join(dir, "modules.dep"))
	if err != nil {
		return nil, err
	}
	defer dep.Close()
	s := bufio.NewScanner(dep)
	s.Buffer(make([]byte, 64*1024), 1024*1024)
	found := map[string]bool{}
	for s.Scan() {
		p, _, ok := strings.Cut(s.Text(), ":")
		if !ok || !strings.HasSuffix(p, ".ko") {
			continue
		}
		name := moduleName(p)
		present[name] = true
		for _, d := range bootModuleDirs {
			if strings.HasPrefix(p, d) {
				found[d] = true
				family = append(family, name)
			}
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	builtin, err := os.ReadFile(filepath.Join(dir, "modules.builtin"))
	if err != nil {
		return nil, err
	}
	for _, p := range strings.Split(string(builtin), "\n") {
		if strings.HasSuffix(p, ".ko") {
			present[moduleName(p)] = true
		}
	}
	var missing []string
	for _, m := range bootModules {
		if !present[moduleKey(m)] {
			missing = append(missing, m)
		}
	}
	for _, m := range processorModules {
		if !present[moduleKey(m.Module)] {
			missing = append(missing, m.Module)
		}
	}
	for _, d := range bootModuleDirs {
		if !found[d] {
			missing = append(missing, d)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("modules loaded before the lock, missing from the kernel of the tree: %s", strings.Join(missing, ", "))
	}
	sort.Strings(family)
	var b strings.Builder
	b.WriteString("# Osixia Atoll: the kernel modules used after the start, loaded before\n")
	b.WriteString("# their loading is locked (osixia-atoll-modules-lock.service).\n")
	for _, m := range bootModules {
		b.WriteString(m + "\n")
	}
	b.WriteString("# The codecs of HDA sound, which snd_hda_intel may ask for once the lock is set.\n")
	for _, m := range family {
		b.WriteString(m + "\n")
	}
	needed := "# Osixia Atoll: the kernel modules it needs, never forbidden.\n"
	for _, m := range processorModules {
		needed += m.Module + "\n"
	}
	return []treeFile{
		{Path: bootModulesPath, Content: b.String()},
		{Path: neededModulesPath, Content: needed + b.String()},
	}, nil
}

// checkBootModules refuses, in bootModules, a USB host driver, which must
// wait for osixia-atoll-agent --hold-usb, or a module our ISO never uses.
func checkBootModules() error {
	refused := map[string]bool{"hci_vhci": true, "vhci_hcd": true}
	for _, d := range HostUSBDrivers {
		refused[moduleKey(d)] = true
	}
	var errs error
	for _, m := range bootModules {
		if refused[moduleKey(m)] {
			errs = errors.Join(errs, fmt.Errorf("%s loaded before the lock", m))
		}
	}
	return errs
}

// kvmFiles are the units that load the KVM of the processor, as early as
// systemd-modules-load, so before the lock and before osixia-atoll-install
// checks the virtualization: on the system of the installation too. udev
// asks for the same module by the alias of the processor, but says no
// failure; here the unit fails when the module of this processor is missing
// or refuses to load, and only then. « -b » keeps the blacklists applied, as
// systemd-modules-load does.
func kvmFiles() []treeFile {
	var files []treeFile
	for _, m := range processorModules {
		files = append(files,
			treeFile{Path: "usr/lib/systemd/system/" + m.Unit, Content: "[Unit]\n" +
				"Description=Load " + m.Module + " on the processors it runs on\n" +
				"DefaultDependencies=no\nConflicts=shutdown.target\n" +
				"Before=sysinit.target " + modulesLockUnit + " shutdown.target\n\n" +
				"[Service]\nType=oneshot\nRemainAfterExit=yes\nTimeoutStartSec=90s\n" +
				"ExecCondition=/usr/bin/grep -qw " + m.Flag + " /proc/cpuinfo\n" +
				"ExecStart=/usr/sbin/modprobe -b " + m.Module + "\n" +
				"NoNewPrivileges=yes\nCapabilityBoundingSet=CAP_SYS_MODULE\nProtectSystem=strict\nProtectHome=yes\n"},
			treeFile{Path: "usr/lib/systemd/system/sysinit.target.wants/" + m.Unit, Link: "../" + m.Unit})
	}
	return files
}

// The units of the lock, on the installed system only.
const (
	holdUSBUnit     = "osixia-atoll-hold-usb.service"
	modulesLockUnit = "osixia-atoll-modules-lock.service"
	modulesLockConf = "/usr/lib/osixia-atoll/modules-lock.conf"
	// modulesLockTimeout bounds the start of the lock above its steps,
	// udevadm settle (60 s) and the wait for the sound (30 s), so that
	// systemd's 90 s never cuts it short, leaving the loading open.
	modulesLockTimeout = "3min"
)

// modulesLockFiles are the units that end the loading of modules.
func modulesLockFiles() []treeFile {
	return []treeFile{
		// Before the lock and osixia-atoll-agent, with full privileges: the
		// controllers of the USB VM kept from the USB host drivers, which the
		// command line forbids the kernel to load by itself
		// (KernelCommandLine), then the drivers loaded for the controllers
		// the computer keeps, and for the keyboards and mice found behind
		// them alone, the only devices it authorizes there (ARCHITECTURE.md
		// 11.6.1, « Quels contrôleurs », and 11.6.2). Once a start: run again, it would find each controller
		// already bound. Its failure leaves those controllers without driver
		// and holds nothing. Its AppArmor profile, in complain mode until
		// tried, « - » letting it run without (ARCHITECTURE.md 10, « Services »).
		{Path: "usr/lib/systemd/system/" + holdUSBUnit, Content: "[Unit]\n" +
			"Description=Keep the USB controllers of the USB VM from the computer\n" +
			"Before=" + modulesLockUnit + " osixia-atoll-agent.service\n" +
			"ConditionKernelCommandLine=!" + InstallFlag + "\n\n" +
			"[Service]\nType=oneshot\nRemainAfterExit=yes\nAppArmorProfile=-osixia-atoll-hold-usb\n" +
			"ExecStart=/usr/libexec/osixia-atoll/osixia-atoll-agent --hold-usb --installation=iso\n"},
		{Path: "usr/lib/systemd/system/multi-user.target.wants/" + holdUSBUnit, Link: "../" + holdUSBUnit},
		// Once the modules of the list are loaded and udev has handled the
		// hardware found at the start, the USB drivers included: no module
		// loads any more, root included, until the next start
		// (ARCHITECTURE.md 6.0.1, « Noyau durci »). Before osixia-atoll-agent
		// and the sessions, the start window among them, so before any code
		// is typed; before libvirt too, which has no network of its own
		// (no libvirt-daemon-config-network): the VMs are linked by TAP
		// links of osixia-atoll-agent, never a bridge. Then, at most
		// 30 seconds, until each sound controller has its card: the machine
		// driver and the codecs of a DSP (SOF, SoundWire) load once its
		// firmware has started, often after udev has settled; past the
		// limit, the lock anyway (osixia-atoll-agent --wait-sound). Its
		// failure, a timeout included, leaves the loading open until the
		// next start, said in the journal, and holds nothing: a computer
		// that would not start is no safer. Its AppArmor profile covers its three steps,
		// as for the USB controllers above.
		{Path: "usr/lib/systemd/system/" + modulesLockUnit, Content: "[Unit]\n" +
			"Description=Lock the loading of kernel modules until the next start\n" +
			"After=systemd-modules-load.service systemd-udev-trigger.service " + holdUSBUnit + "\n" +
			"Before=osixia-atoll-agent.service libvirtd.service virtqemud.service systemd-user-sessions.service\n" +
			"ConditionKernelCommandLine=!" + InstallFlag + "\n\n" +
			"[Service]\nType=oneshot\nRemainAfterExit=yes\nAppArmorProfile=-osixia-atoll-modules-lock\n" +
			"TimeoutStartSec=" + modulesLockTimeout + "\n" +
			"ExecStartPre=-/usr/bin/udevadm settle --timeout=60\n" +
			"ExecStartPre=-/usr/libexec/osixia-atoll/osixia-atoll-agent --wait-sound --installation=iso\n" +
			"ExecStart=/usr/lib/systemd/systemd-sysctl " + modulesLockConf + "\n"},
		{Path: "usr/lib/systemd/system/multi-user.target.wants/" + modulesLockUnit, Link: "../" + modulesLockUnit},
		// Outside sysctl.d: systemd-sysctl.service, early in the start,
		// would lock before the hardware is found.
		{Path: modulesLockConf[1:], Content: "kernel.modules_disabled = 1\n"},
	}
}
