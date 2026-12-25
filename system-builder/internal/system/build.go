package system

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/apparmor"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/systemfetch"
	"github.com/osixia/atoll/contracts/updatetrust"
	"github.com/osixia/atoll/system-builder/internal/sbom"
)

// OS is the OSTree name of the system (its stateroot).
const OS = "osixia-atoll"

// Ref is the branch the CI publishes.
const Ref = "osixia-atoll/" + Suite + "/x86_64"

// Packages of Debian every system has, before Atoll's (its meta-package
// will bring the rest).
var basePackages = []string{
	"systemd", "systemd-sysv", "udev", "dbus", "linux-image-amd64", "dracut",
	"composefs", "systemd-boot", "systemd-boot-efi", "e2fsprogs", "kmod",
	"fsverity",
	// systemd-veritysetup, for the installation's initramfs (iso.go) and
	// cryptsetup for the installer and the vaults.
	"systemd-cryptsetup", "systemd-tpm",
	// What systemd loads to open root and data by the TPM (ARCHITECTURE.md
	// 6.0.1), in the system and its initramfs (tpmLibraries).
	"libtss2-esys-3.0.2-0t64", "libtss2-rc0t64", "libtss2-mu-4.0.1-0t64", "libtss2-tctildr0t64", "libtss2-tcti-device0t64",
	// The installer (osixia-atoll-install): partitions and their file
	// systems, the EFI partition.
	"systemd-repart", "dosfstools",
	// The sessions of the start window and of a person, system services
	// opened by PAM (ARCHITECTURE.md 6.0.1): pam_systemd, for logind to know
	// them as any session.
	"libpam-systemd",
	// The accounts of the persons and the identities of the islets, userdb
	// records of osixia-atoll-agent in /run/userdb (ARCHITECTURE.md 2.1):
	// its postinst adds systemd to the passwd and group lines of
	// nsswitch.conf.
	"libnss-systemd",
	// The sound of the computers whose controller is Intel's DSP (SOF):
	// its firmware, signed by Intel, which the kernel loads into the DSP,
	// from non-free-firmware, and the configuration of its inputs and
	// outputs for PipeWire. Without them, no card, and the wait for the
	// sound before the modules are locked (modules.go) reaches its limit.
	"firmware-sof-signed", "alsa-ucm-conf",
	// The audit of the kernel of the secure journal, running while the
	// option is on (audit.go, ARCHITECTURE.md 13.2).
	"auditd",
}

// The authoritative inventory travels inside the signed OSTree deployment.
const systemInventory = "usr/share/osixia-atoll/sbom.cdx.json"

// BuildOptions describe one version of the system.
type BuildOptions struct {
	UpdateTrust []byte
	UpdateURL   string // optional HTTPS publication root
	Version     string // IMAGE_VERSION, e.g. 2026.12.0
	Key         string // ed25519 secret key in OSTree's format (keygen)
	// SecureBoot is the directory of the Secure Boot keys PK, KEK and db
	// (keygen, secureboot.go): db signs systemd-boot and the UKIs.
	SecureBoot string
	// RevokedUKIs are the UKIs the dbx of the version revokes, every one
	// revoked so far, by the SHA-256 of their signed image (ParseRevokedUKIs,
	// secureboot.go); none: no dbx in the version, the firmware's left.
	RevokedUKIs []string
	Debs        []string // Atoll's packages, .deb files
	Packages    []string // more packages of Debian
	Mirror      string
	Keyring     string // Debian's archive keyring for the build tree, if the computer's is not recent enough
	KernelArgs  string // added to the UKIs' command line (development only)
	// Development is a version never published: it keeps the consoles
	// (noConsoles) and takes KernelArgs (ARCHITECTURE.md 2.1).
	Development bool
	Refresh     bool // rebuild the build tree
	ISO         bool // also make the version's ISO (iso.go)
	// SignSummary signs the repository's summary. ostree takes the key only
	// on its command line, where every process of the computer can read it:
	// only in the build virtual machine, where nothing else runs.
	SignSummary bool
}

// check refuses a version name out of the pattern, and arguments of the
// kernel outside development: one of them, systemd.debug_shell, opens a root
// shell without a password.
func (o BuildOptions) check() error {
	if (o.UpdateURL != "") != (len(o.UpdateTrust) > 0) {
		return errors.New("-update-url and -update-trust must be supplied together")
	}
	if o.UpdateURL != "" {
		if _, err := updatetrust.Bootstrap(o.UpdateTrust, time.Now()); err != nil {
			return fmt.Errorf("invalid update trust: %w", err)
		}
		if _, err := systemfetch.Base(o.UpdateURL); err != nil {
			return fmt.Errorf("invalid update URL: %w", err)
		}
	}
	if !installmedia.ValidVersion(o.Version) {
		return fmt.Errorf("version %q: digits, letters and . ~ + - only, starting with a digit", o.Version)
	}
	if o.KernelArgs != "" && !o.Development {
		return errors.New("-kernel-args is for a development version only (-development)")
	}
	return nil
}

// noConsoles mask every way to sign in or get a shell on a console but the
// sessions osixia-atoll-agent opens (ARCHITECTURE.md 2.1): the getty of a
// serial or virtual machine console, those systemd's generator starts from
// the kernel's console, and the debug shell.
func noConsoles() []treeFile {
	var files []treeFile
	for _, unit := range []string{"serial-getty@.service", "console-getty.service", "container-getty@.service", "debug-shell.service"} {
		files = append(files, treeFile{Path: "etc/systemd/system/" + unit, Link: "/dev/null"})
	}
	return files
}

// Build assembles the tree, commits it signed, publishes its delta from
// the previous version and makes its two UKIs.
func Build(ctx context.Context, r *Runner, w Work, o BuildOptions) error {
	if err := o.check(); err != nil {
		return err
	}
	secret, err := os.ReadFile(o.Key)
	if err != nil {
		return err
	}
	private, err := systemPrivateKey(string(secret))
	if err != nil {
		return fmt.Errorf("%s: %w", o.Key, err)
	}
	public := systemPublicKey(private)
	sbKeys, err := LoadSecureBootKeys(o.SecureBoot)
	if err != nil {
		return fmt.Errorf("Secure Boot keys: %w", err)
	}
	now := time.Now()
	enrollments, err := Enrollments(sbKeys, now)
	if err != nil {
		return err
	}
	dbx, err := DBX(sbKeys, o.RevokedUKIs, now)
	if err != nil {
		return fmt.Errorf("dbx: %w", err)
	}
	if dbx != nil {
		enrollments = append(enrollments, *dbx)
	}
	if o.Mirror == "" {
		o.Mirror = DefaultMirror
	}
	if err := EnsureBuilder(ctx, r, w, o.Mirror, o.Keyring, o.Refresh); err != nil {
		return err
	}
	_, pcrPublic, err := LoadPCRPolicyKey(o.SecureBoot)
	if err != nil {
		return err
	}
	if err := installSigningKey(ctx, r, w, o.SecureBoot); err != nil {
		return err
	}
	defer r.Run(context.WithoutCancel(ctx), "rm", "-f", w.Host(inDBKey), w.Host(inDBCert), w.Host(inPCRKey), w.Host(inPCRPublic))
	if err := makeTree(ctx, r, w, o, public, enrollments, pcrPublic); err != nil {
		return err
	}
	kver, err := kernelVersion(w)
	if err != nil {
		return err
	}
	if err := commit(ctx, r, w, o, string(secret)); err != nil {
		return err
	}
	if err := r.Run(ctx, "mkdir", "-p", w.Host(InOut)); err != nil {
		return err
	}
	for _, slot := range Slots {
		if err := makeUKI(ctx, r, w, kver, o.Version, slot, o.KernelArgs); err != nil {
			return err
		}
		if err := checkUKIPolicy(w.Host(filepath.Join(InOut, installmedia.UKIName(o.Version, slot))), pcrPublic); err != nil {
			return err
		}
	}
	manifest, err := systemManifest(ctx, r, w, o.Version)
	if err != nil {
		return err
	}
	if len(o.UpdateTrust) > 0 {
		if err := r.install(ctx, w, filepath.Join(InOut, installmedia.TrustName), o.UpdateTrust, 0644); err != nil {
			return err
		}
	}
	if err := writeUpdateManifest(ctx, r, w, manifest, private); err != nil {
		return err
	}
	if o.ISO {
		if err := makeISO(ctx, r, w, kver, o.Version, o.KernelArgs, manifest, len(o.UpdateTrust) > 0); err != nil {
			return err
		}
	}
	// Export the same bytes for organisations that collect the version's
	// inventory without booting it. Only the copy in the commit is signed.
	if err := r.Run(ctx, "install", "-m", "0644", w.Host(filepath.Join(InTree, systemInventory)),
		w.Host(filepath.Join(InOut, "osixia-atoll-"+o.Version+".cdx.json"))); err != nil {
		return err
	}
	return r.install(ctx, w, filepath.Join(InOut, "system.pub"), []byte(public+"\n"), 0o644)
}

func checkQEMUIsletSupport(ctx context.Context, tree string, output func(context.Context, string, ...string) (string, error)) error {
	// Partial test builds can omit the agent and its dependencies.
	if _, err := os.Stat(filepath.Join(tree, "usr/libexec/osixia-atoll/osixia-atoll-agent")); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, probe := range []struct{ flag, arg, name string }{
		{"-spice", "help", "spice"},
		{"-device", "virtio-vga-gl,help", "virtio-vga-gl"},
	} {
		out, err := output(ctx, tree, "qemu-system-x86_64", probe.flag, probe.arg)
		// -spice help prints the options on stdout and exits with 1.
		var exit *exec.ExitError
		if err != nil && !(probe.flag == "-spice" && errors.As(err, &exit) && exit.ExitCode() == 1) {
			return fmt.Errorf("checking QEMU %s in the system tree: %w", probe.name, err)
		}
		// QEMU can exit successfully even for an unknown device.
		options, found := strings.CutPrefix(out, probe.name+" options:\n")
		if !found || !strings.Contains(options, "=<") {
			return fmt.Errorf("QEMU in the system tree did not list %s options", probe.name)
		}
	}
	drivers, err := output(ctx, tree, "qemu-system-x86_64", "-audiodev", "help")
	if err != nil {
		return fmt.Errorf("checking QEMU audio in the system tree: %w", err)
	}
	for line := range strings.SplitSeq(drivers, "\n") {
		if strings.TrimSpace(line) == "pipewire" {
			return nil
		}
	}
	return errors.New("QEMU in the system tree did not list the pipewire audio driver")
}

func makeTree(ctx context.Context, r *Runner, w Work, o BuildOptions, public string, enrollments []Enrollment, pcrPublic []byte) error {
	b := w.Builder()
	if err := r.RemoveAll(ctx, w.Host(InTree)); err != nil {
		return err
	}
	// mmdebstrap starts as the person who builds, who cannot create it in
	// the build tree; it takes an existing empty directory.
	if err := r.Run(ctx, "mkdir", w.Host(InTree)); err != nil {
		return err
	}
	version, err := RebuiltVersion(w)
	if err != nil {
		return err
	}
	include := append(append([]string{}, basePackages...), o.Packages...)
	// All the .deb files in one directory: mmdebstrap's file-mirror-automount
	// hook fails to unmount those of two directories with parents in common.
	local := append([]string{}, o.Debs...)
	for _, d := range RebuiltDebs(version) {
		local = append(local, filepath.Join(w.Host(InOstree), d))
	}
	debs, err := stageDebs(w, local)
	if err != nil {
		return err
	}
	include = append(include, debs...)
	if err := r.exec(ctx, []string{"mmdebstrap", r.mmdebstrapMode(), "--variant=minbase",
		"--hook-dir=/usr/share/mmdebstrap/hooks/file-mirror-automount",
		"--keyring=" + w.Host(InKeyring),
		"--include=" + strings.Join(include, ","), Suite, w.Host(InTree),
		"deb " + o.Mirror + " " + Suite + " main non-free-firmware"}); err != nil {
		return err
	}
	// Read package inventories now: slimSteps removes the documentation.
	listing, err := r.Output(ctx, b, "dpkg-query", "--admindir="+InTree+"/var/lib/dpkg", "-W", "-f="+sbom.QueryFormat)
	if err != nil {
		return err
	}
	inventory, err := sbom.System(w.Host(InTree), o.Version, listing, o.Development)
	if err != nil {
		return fmt.Errorf("system inventory: %w", err)
	}
	kver, err := kernelVersion(w)
	if err != nil {
		return err
	}
	modules := filepath.Join(InTree, "usr/lib/modules", kver)
	for _, s := range slimSteps(InTree, kver) {
		if err := r.Chroot(ctx, b, s...); err != nil {
			return err
		}
	}
	// Only compiled locale data enters the deployment. Validate it with
	// the target libc, including when the build tree came from the cache.
	for _, base := range installmedia.Locales() {
		if err := r.Chroot(ctx, b, "localedef", "--no-archive", "-i", base, "-f", "UTF-8",
			filepath.Join(InTree, "usr/lib/locale", base+".utf8")); err != nil {
			return err
		}
		if err := r.Chroot(ctx, w.Host(InTree), "env", "LC_ALL="+base+".UTF-8", "sh", "-ec", `test "$(locale charmap)" = UTF-8`); err != nil {
			return err
		}
	}
	if err := checkModules(w.Host(modules)); err != nil {
		return err
	}
	// The modules Atoll uses after the start, each in this kernel, loaded
	// before their loading is locked (modules.go).
	if err := checkBootModules(); err != nil {
		return err
	}
	modulesLoad, err := bootModulesFiles(w.Host(modules))
	if err != nil {
		return err
	}
	if err := checkLibvirtDrivers(w.Host(InTree)); err != nil {
		return err
	}
	if err := checkQEMUIsletSupport(ctx, w.Host(InTree), r.commandOutput); err != nil {
		return err
	}
	osRelease, err := os.ReadFile(filepath.Join(w.Host(InTree), "usr/lib/os-release"))
	if err != nil {
		return err
	}
	// No systemd-firstboot, development included: it asks the language, the
	// keyboard, the time zone and a password of root on a console nobody
	// sees, and holds the whole start meanwhile. The installation is to give
	// the first three; until then, the defaults of Debian.
	files := append(treeFiles(public, OSRelease(string(osRelease), o.Version)),
		treeFile{Path: "etc/systemd/system/systemd-firstboot.service", Link: "/dev/null"})
	cert, err := os.ReadFile(w.Host(inDBCert))
	if err != nil {
		return err
	}
	files = append(files, treeFile{Path: "usr/lib/osixia-atoll/db.crt", Content: string(cert)})
	if o.UpdateURL != "" {
		files = append(files, treeFile{Path: "usr/lib/osixia-atoll/" + installmedia.TrustName, Content: string(o.UpdateTrust)}, treeFile{Path: "usr/lib/osixia-atoll/system.url", Content: o.UpdateURL + "\n"})
	}
	files = append(append(files, modulesLoad...), treeFile{Path: systemInventory, Content: string(inventory)})
	files = append(files, enrollmentFiles(enrollments)...)
	files = append(files, treeFile{Path: PCRPublicInTree, Content: string(pcrPublic)})
	if !o.Development {
		files = append(files, noConsoles()...)
	}
	if err := r.installFiles(ctx, w, InTree, files); err != nil {
		return err
	}
	// The PAM services of /usr/lib/pam.d, which Debian's libpam does not
	// read (pam.go).
	pamSteps, err := pamCopySteps(w.Host(InTree))
	if err != nil {
		return err
	}
	for _, s := range pamSteps {
		if err := r.Run(ctx, s...); err != nil {
			return err
		}
	}
	if err := checkPAM(w.Host(InTree)); err != nil {
		return err
	}
	// The setuid and setgid programs: the bit off those not needed, then
	// none but the expected (setuid.go).
	for _, s := range dropSetuidSteps(w.Host(InTree)) {
		if err := r.Run(ctx, s...); err != nil {
			return err
		}
	}
	setuid, err := r.Output(ctx, w.Host(InTree), setuidListCommand...)
	if err != nil {
		return err
	}
	if err := checkSetuid(setuid); err != nil {
		return err
	}
	// The rest of the hardening, then the checks of the tree's modes and
	// of the units it enables (hardening.go).
	if err := hardenTree(ctx, r, w.Host(InTree)); err != nil {
		return err
	}
	if err := r.Chroot(ctx, w.Host(InTree), "test", "-x", "/usr/bin/3cpio"); err != nil {
		return err
	}
	if err := r.Run(ctx, "install", "-m", "644",
		filepath.Join(w.Host(InTree), "boot", "vmlinuz-"+kver), w.Host(filepath.Join(modules, "vmlinuz"))); err != nil {
		return err
	}
	if err := r.Chroot(ctx, b, signCommand(filepath.Join(InTree, systemdBootEFI), filepath.Join(InTree, systemdBootEFI+".signed"))...); err != nil {
		return err
	}
	drop := "/usr/lib/systemd/system/ostree-prepare-root.service.d/osixia-atoll-reboot.conf"
	tpm, err := tpmLibraries(w.Host(InTree))
	if err != nil {
		return err
	}
	// root encrypted, opened by the TPM: systemd-cryptsetup and the
	// libraries it loads, which dracut does not follow (its tpm2-tss module
	// wants tpm2-tools); systemd-pcrextend, which measures enter-initrd in
	// PCR 11 before root is opened and leave-initrd when the initramfs
	// ends, after which the TPM gives root's key no more (pcrpolicy.go).
	// The drivers of the TPM, and those of an authenticated root
	// (rootDrivers).
	// No code typed before root (ARCHITECTURE.md 6.0.1, « Récupération »):
	// no password agent, the TPM's refusal said, then the computer off.
	args := append([]string{"dracut", "--tmpdir", "/tmp", "--force", "--no-hostonly",
		"--add", "ostree systemd-cryptsetup systemd-pcrextend shutdown", "--add-drivers", rootDrivers, "--include", drop, drop,
		"--include", noCodeDir, "/", "--install", "cat sleep"}, initramfsTrim...)
	for _, l := range tpm {
		args = append(args, "--install", l)
	}
	initrd := filepath.Join("/usr/lib/modules", kver, "initramfs.img")
	args = append(args, "--kver", kver, initrd)
	if err := r.Chroot(ctx, w.Host(InTree), args...); err != nil {
		return err
	}
	list, err := r.Output(ctx, w.Host(InTree), "3cpio", "--list", initrd)
	if err != nil {
		return err
	}
	builtin, err := os.ReadFile(filepath.Join(w.Host(modules), "modules.builtin"))
	if err != nil {
		return err
	}
	if err := checkRootDrivers(list, builtin); err != nil {
		return err
	}
	if err := checkPCRPhaseFiles(list); err != nil {
		return err
	}
	if o.ISO {
		if err := makeInstallInitramfs(ctx, r, w, kver); err != nil {
			return err
		}
	}
	return ostreeLayout(ctx, r, w)
}

// ostreeLayout turns the Debian tree into an OSTree commit: /etc under
// /usr, the person's directories under /var, nothing in /boot.
func ostreeLayout(ctx context.Context, r *Runner, w Work) error {
	t := w.Host(InTree)
	steps := [][]string{
		{"find", t + "/boot", "-mindepth", "1", "-delete"},
		{"rm", "-f", t + "/etc/resolv.conf"},
		// As root, mmdebstrap makes device files in /dev, which a commit
		// cannot hold; the system's /dev is mounted at each start.
		{"find", t + "/dev", "-mindepth", "1", "-delete"},
		{"mv", t + "/etc", t + "/usr/etc"},
		{"find", t + "/var/cache/apt", t + "/var/lib/apt/lists", t + "/var/log", "-mindepth", "1", "!", "-type", "d", "-delete"},
		{"rm", "-f", t + "/var/cache/debconf/config.dat-old", t + "/var/cache/debconf/templates.dat-old"},
		{"mv", t + "/root", t + "/var/roothome"},
		{"ln", "-s", "var/roothome", t + "/root"},
		{"mkdir", "-p", t + "/sysroot", t + "/efi"},
		{"ln", "-s", "sysroot/ostree", t + "/ostree"},
	}
	for _, d := range []string{"home", "srv", "mnt", "opt"} {
		steps = append(steps, []string{"rm", "-rf", t + "/" + d}, []string{"mkdir", "-p", t + "/var/" + d},
			[]string{"ln", "-s", "var/" + d, t + "/" + d})
	}
	for _, s := range steps {
		if err := r.Run(ctx, s...); err != nil {
			return err
		}
	}
	return nil
}

func commit(ctx context.Context, r *Runner, w Work, o BuildOptions, secret string) error {
	b := w.Builder()
	if _, err := os.Stat(filepath.Join(w.Host(InRepo), "config")); err != nil {
		if err := r.Chroot(ctx, b, "ostree", "init", "--repo="+InRepo, "--mode=archive"); err != nil {
			return err
		}
	}
	parent, _ := r.Output(ctx, b, "ostree", "rev-parse", "--repo="+InRepo, Ref)
	key := filepath.Join(InKeys, "system.key")
	if err := r.install(ctx, w, key, []byte(secret), 0o600); err != nil {
		return err
	}
	defer r.Run(context.WithoutCancel(ctx), "rm", "-f", w.Host(key))
	if err := r.Chroot(ctx, b, "ostree", "commit", "--repo="+InRepo, "--branch="+Ref,
		"--tree=dir="+InTree, "--generate-composefs-metadata", "--generate-sizes", "--owner-uid=0", "--owner-gid=0",
		"--sign-from-file="+key, "--sign-type=ed25519",
		"--subject=Osixia Atoll "+o.Version, "--add-metadata-string=version="+o.Version); err != nil {
		return err
	}
	if strings.TrimSpace(parent) != "" {
		if err := r.Chroot(ctx, b, "ostree", "static-delta", "generate", "--repo="+InRepo, "--to="+Ref); err != nil {
			return err
		}
	}
	args := []string{"ostree", "summary", "--repo=" + InRepo, "--update"}
	if o.SignSummary {
		r.Secrets = append(r.Secrets, secret)
		args = append(args, "--sign-type=ed25519", "--sign="+secret)
	}
	return r.Chroot(ctx, b, args...)
}

// Slots are the two stable boot locations (ARCHITECTURE.md 13.3).
var Slots = []string{"a", "b"}

// KernelCommandLine is the fixed, signed command line of a slot's UKI:
// no root=, systemd finds root by its partition type on the disk
// systemd-boot started from, never on another disk which would carry the
// same label, and opens it by the TPM when it is encrypted (its UKI being
// measured); the bare word ostree starts OSTree's services, the slot
// suffix names /ostree/root.a or root.b (OSTree's aboot convention);
// an initramfs that fails restarts the computer, without a shell
// (ARCHITECTURE.md 6.0.1, « Avant la saisie du secret »).
func KernelCommandLine(slot, extra string) string {
	// The USB host drivers never loaded by the kernel itself: from power-on,
	// nothing plugged in is driven by the computer until osixia-atoll-agent
	// --hold-usb has kept the controllers of the USB VM from them
	// (ARCHITECTURE.md 11.6.2). Same list as usbvm.HostDrivers. No USB
	// device authorized by default, whatever controller adds it: on those
	// the computer keeps, osixia-atoll-agent authorizes the keyboards and
	// mice alone (ARCHITECTURE.md 11.6.1, « Quels contrôleurs »).
	// SysRq off from the kernel's start, before the initramfs
	// (ARCHITECTURE.md 6.0.1); kernelSysctl keeps it so once systemd applies
	// its own default. Lockdown in confidentiality mode, Secure Boot or
	// not: root neither writes nor reads the kernel's memory
	// (ARCHITECTURE.md 6.0.1, « Noyau verrouillé »). No process attaches
	// to another, root included (ARCHITECTURE.md 11.1, « Mémoire des
	// îlots »). systemd imports no setting passed at the start, from the
	// EFI partition or the firmware, in the initramfs nor after it: none is
	// authenticated, and nothing here uses them (ARCHITECTURE.md 6.0.1,
	// « Rien de repris de la partition EFI »). Then hardenedKernel.
	args := []string{"rw", "ostree", "rd.shell=0", "rd.emergency=reboot", "systemd.import_credentials=no", "androidboot.slot_suffix=_" + slot, "quiet",
		"modprobe.blacklist=" + strings.Join(HostUSBDrivers, ","), "usbcore.authorized_default=0", "sysctl.kernel.sysrq=0", "lockdown=confidentiality", "sysctl.kernel.yama.ptrace_scope=3"}
	args = append(args, hardenedKernel...)
	if extra = strings.TrimSpace(extra); extra != "" {
		args = append(args, extra)
	}
	return strings.Join(args, " ")
}

// hardenedKernel hardens Debian's kernel by its command line, without
// building another (ARCHITECTURE.md 6.0.1, « Noyau durci »): the IOMMU
// forced and strict, the PCI bridges kept from memory before the kernel
// takes it; no hyperthreading, which root cannot turn on again, so that
// two environments never share a core; the kernel's mitigations, PTI
// included; memory cleared when allocated and freed; slab caches never
// merged, pages shuffled, the kernel stack offset random; neither vsyscall
// nor debugfs; no IPv6 stack, the computer speaking IPv4 alone, the
// network VM keeping its own (ARCHITECTURE.md 11.6.3).
var hardenedKernel = []string{
	"intel_iommu=on", "iommu=force", "iommu.strict=1", "efi=disable_early_pci_dma",
	"nosmt=force", "mitigations=auto", "pti=on",
	"init_on_alloc=1", "init_on_free=1", "slab_nomerge", "page_alloc.shuffle=1", "randomize_kstack_offset=on",
	"vsyscall=none", "debugfs=off", "ipv6.disable=1",
}

// kernelSysctl comes after systemd's 50-default.conf, which turns part of
// SysRq on: no key combination acts on the kernel (ARCHITECTURE.md 6.0.1);
// Yama at 3, which nothing lowers until the next start: no process
// attaches to another, root included (ARCHITECTURE.md 11.1). Then the
// settings of ARCHITECTURE.md 6.0.1, « Noyau durci »: the kernel's
// addresses, log, perf and BPF kept from programs without privileges, no
// other kernel loaded, the files of shared directories protected, no core
// dump of any program, setuid or not, written anywhere (the kernel hands
// it to /bin/false); the IPv4 settings of an endpoint, except forwarding,
// which osixia-atoll-agent turns on for the way out of the firewall VM
// (ARCHITECTURE.md 11.6.3). rp_filter also by the glob, which
// 50-default.conf sets to 2 for each link, the kernel taking the higher
// of all and the link's. User namespaces stay: WebKit's sandbox needs them.
var kernelSysctl = treeFile{Path: "usr/lib/sysctl.d/90-osixia-atoll.conf", Content: `kernel.sysrq = 0
kernel.yama.ptrace_scope = 3
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.perf_event_paranoid = 3
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
kernel.kexec_load_disabled = 1
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
kernel.core_pattern = |/bin/false
net.ipv4.conf.all.accept_local = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.shared_media = 0
net.ipv4.conf.default.shared_media = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.arp_filter = 1
net.ipv4.conf.all.arp_ignore = 2
net.ipv4.conf.all.route_localnet = 0
net.ipv4.conf.all.drop_gratuitous_arp = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.*.rp_filter = 1
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.ip_local_port_range = 32768 65535
net.ipv4.tcp_rfc1337 = 1
net.ipv4.tcp_syncookies = 1
`}

// journaldConf keeps the journal of the computer across its starts, in
// /var on root (ARCHITECTURE.md 13.2): OSTree does not deploy the /var of
// the commit, and without /var/log/journal journald's default (auto) keeps
// it in /run alone, lost at each start. Its size stays journald's default.
// Seal=yes seals its files once osixia-atoll-agent has made the sealing
// key, the secure journal on (ARCHITECTURE.md 13.2, « Journal sécurisé »);
// without the key, nothing is sealed. MaxFileSec=1week starts a new file
// each week at least: journald removes a file whole once its last entry
// is older than the retention osixia-atoll-agent gives it (its own
// drop-in in /etc), so an entry outlives it by a week at most.
// Audit=keep: journald collects the records of the audit of the kernel
// (audit.go) without ever turning it on itself, which would cost every
// program its system calls with the secure journal off.
var journaldConf = treeFile{Path: "usr/lib/systemd/journald.conf.d/90-osixia-atoll.conf", Content: "[Journal]\nStorage=persistent\nSeal=yes\nMaxFileSec=1week\nAudit=keep\n"}

// HostUSBDrivers are the USB host drivers of the computer.
var HostUSBDrivers = []string{"xhci_pci", "xhci_pci_renesas", "ehci_pci", "ohci_pci", "uhci_hcd"}

// RootLabel is the GPT label of the partition that holds the system.
const RootLabel = "osixia-atoll-root"

func makeUKI(ctx context.Context, r *Runner, w Work, kver, version, slot, extra string) error {
	modules := filepath.Join(InTree, "usr/lib/modules", kver)
	args := []string{"ukify", "build",
		"--linux=" + filepath.Join(modules, "vmlinuz"), "--initrd=" + filepath.Join(modules, "initramfs.img"),
		"--os-release=@" + filepath.Join(InTree, "usr/lib/os-release"),
		"--cmdline=" + KernelCommandLine(slot, extra),
		// The UKI signed by db; the kernel inside it, which systemd-stub
		// starts, needs no signature of its own, and systemd-sbsign cannot
		// tell ukify whether Debian's already has one.
		"--signtool=systemd-sbsign", "--secureboot-private-key=" + inDBKey, "--secureboot-certificate=" + inDBCert, "--no-sign-kernel",
		"--output=" + filepath.Join(InOut, installmedia.UKIName(version, slot))}
	// The values of PCR 11 in its initramfs, signed (pcrpolicy.go).
	args = append(args, pcrPolicyArgs()...)
	return r.Chroot(ctx, w.Builder(), args...)
}

func kernelVersion(w Work) (string, error) {
	entries, err := os.ReadDir(filepath.Join(w.Host(InTree), "usr/lib/modules"))
	if err != nil {
		return "", err
	}
	var kernels []string
	for _, e := range entries {
		if e.IsDir() {
			kernels = append(kernels, e.Name())
		}
	}
	if len(kernels) != 1 {
		return "", fmt.Errorf("expected one kernel in the tree, found %v", kernels)
	}
	return kernels[0], nil
}

// stageDebs copies Atoll's packages where the namespace's root and dpkg
// can read them.
func stageDebs(w Work, debs []string) ([]string, error) {
	dir := filepath.Join(w.Dir, "debs")
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var staged []string
	for _, d := range debs {
		if !strings.HasSuffix(d, ".deb") {
			return nil, fmt.Errorf("%s: not a .deb", d)
		}
		dst := filepath.Join(dir, filepath.Base(d))
		if err := copyFile(d, dst, 0o644); err != nil {
			return nil, err
		}
		staged = append(staged, dst)
	}
	sort.Strings(staged)
	return staged, nil
}

// OSRelease adds the image's name and version to Debian's os-release:
// systemd-boot orders the UKIs by IMAGE_VERSION.
func OSRelease(debian, version string) string {
	var lines []string
	for _, l := range strings.Split(strings.TrimRight(debian, "\n"), "\n") {
		if strings.HasPrefix(l, "IMAGE_ID=") || strings.HasPrefix(l, "IMAGE_VERSION=") {
			continue
		}
		lines = append(lines, l)
	}
	lines = append(lines, "IMAGE_ID="+OS, "IMAGE_VERSION="+version)
	return strings.Join(lines, "\n") + "\n"
}

// treeFile is a file, or a symbolic link when Link is set, added to the tree.
type treeFile struct {
	Path    string
	Content string
	Link    string
}

// noCodeDir holds, in the tree, what the system's initramfs gets beside
// dracut's modules: root and data are opened by the TPM alone, never by a
// typed code (ARCHITECTURE.md 6.0.1, « Récupération »). The password
// agents masked, systemd-cryptsetup fails when the TPM refuses root, which
// shows noCodeMessage on the console, then turns the computer off, before
// the wait for root ends in a restart. The
// console's own font (code page 437) has é, è and à, not the typographic
// apostrophe.
const (
	noCodeDir     = "/usr/lib/osixia-atoll/initramfs"
	noCodeText    = "/usr/lib/osixia-atoll/no-code.txt"
	noCodeMessage = "\033[2J\033[H\n\n" +
		"  Osixia Atoll ne peut pas s'ouvrir sur cet ordinateur :\n" +
		"  son démarrage a changé depuis la dernière fois.\n\n" +
		"  Pour le réparer, démarrez-le sur la clé d'installation d'Osixia Atoll.\n\n" +
		"  L'ordinateur va s'éteindre.\n"
)

// Keep the session read-only on both names of the profile service.
// This restriction belongs only to our ISO, never to another desktop
// sharing the system bus with an added Atoll session.
const powerBusPolicy = `<busconfig>
  <policy context="default">
    <deny send_destination="org.freedesktop.UPower.PowerProfiles" send_type="method_call"/>
    <deny send_destination="net.hadess.PowerProfiles" send_type="method_call"/>
    <allow send_destination="org.freedesktop.UPower.PowerProfiles" send_interface="org.freedesktop.DBus.Properties" send_member="GetAll"/>
    <allow send_destination="net.hadess.PowerProfiles" send_interface="org.freedesktop.DBus.Properties" send_member="GetAll"/>
    <allow send_destination="org.freedesktop.UPower.PowerProfiles" send_interface="org.freedesktop.DBus.Properties" send_member="Get"/>
    <allow send_destination="net.hadess.PowerProfiles" send_interface="org.freedesktop.DBus.Properties" send_member="Get"/>
  </policy>
  <policy user="root">
    <allow send_destination="org.freedesktop.UPower.PowerProfiles"/>
    <allow send_destination="net.hadess.PowerProfiles"/>
  </policy>
</busconfig>
`

// Restrict both sockets at bind time, before libvirtd or the session starts.
// The read-only socket would otherwise expose the list of other people's VMs.
const libvirtSocketPolicy = "[Socket]\nSocketUser=root\nSocketGroup=root\nSocketMode=0600\n"

// sealDisksUnit seals the disks before osixia-atoll-agent; rootLocksLock is
// the lock it shares with the other changes of the locks of root
// (root_lock.go of the agent).
const (
	// checkDisksUnit is required by the mount of data on a computer
	// installed with an authenticated disk (osixia-atoll-install, disk.go).
	checkDisksUnit = "osixia-atoll-check-disks.service"
	sealDisksUnit  = "osixia-atoll-seal-disks.service"
	rootLocksLock  = "/run/osixia-atoll-root.lock"
)

func treeFiles(public, osRelease string) []treeFile {
	return append([]treeFile{
		{Path: "usr/lib/os-release", Content: osRelease},
		{Path: "usr/lib/osixia-atoll/system.ref", Content: Ref + "\n"},
		// Tells the programs of Atoll that check their AppArmor profile
		// that they run on our ISO, where none starts without it
		// (contracts/apparmor, ARCHITECTURE.md 10).
		{Path: strings.TrimPrefix(apparmor.ISOMarker, "/"), Content: "Osixia Atoll\n"},
		{Path: "usr/lib/systemd/system/libvirtd.socket.d/osixia-atoll.conf", Content: libvirtSocketPolicy},
		{Path: "usr/lib/systemd/system/libvirtd-ro.socket.d/osixia-atoll.conf", Content: libvirtSocketPolicy},
		// mmdebstrap copies the name and the name servers of the computer
		// that builds: neither belongs in a published system. osixia-atoll-agent
		// sets the computer's name at each start.
		{Path: "etc/dbus-1/system.d/osixia-atoll-energy.conf", Content: powerBusPolicy},
		{Path: "etc/hostname", Content: OS + "\n"},
		{Path: "etc/hosts", Content: "127.0.0.1\tlocalhost\n127.0.1.1\t" + OS + "\n::1\tlocalhost ip6-localhost ip6-loopback\n"},
		{Path: "usr/lib/ostree/prepare-root.conf", Content: "[composefs]\nenabled = signed\nkeypath = /etc/ostree/initramfs-root-binding.key\n"},
		{Path: "etc/ostree/initramfs-root-binding.key", Content: public + "\n"},
		kernelSysctl,
		journaldConf,
		// The GPT grow flag concerns the backing partition. The mounted
		// root is a read-only composefs tree and cannot be grown.
		{Path: "etc/systemd/system/systemd-growfs-root.service", Link: "/dev/null"},
		// Restore dracut at shutdown to close the encrypted root or detach
		// the ISO's verity volume. Use only the verified system image,
		// never an initrd from the ESP. /run/initramfs still has boot logs,
		// which 3cpio refuses without --force. Keep dracut's failure cleanup.
		{Path: "usr/lib/systemd/system/dracut-shutdown.service.d/osixia-atoll.conf", Content: "[Service]\nWorkingDirectory=/run/initramfs\n" +
			"ExecStop=\nExecStop=/usr/bin/3cpio --extract --force /usr/lib/modules/%v/initramfs.img\n"},
		// A tree that cannot be mounted restarts the computer instead of
		// leaving it in the emergency shell, so that the boot counting
		// brings back the previous version.
		{Path: "usr/lib/systemd/system/ostree-prepare-root.service.d/osixia-atoll-reboot.conf", Content: "[Unit]\nFailureAction=reboot\n"},
		// Included in the initramfs alone (noCodeDir).
		{Path: noCodeDir[1:] + "/etc/systemd/system/systemd-ask-password-console.path", Link: "/dev/null"},
		{Path: noCodeDir[1:] + "/etc/systemd/system/systemd-ask-password-wall.path", Link: "/dev/null"},
		// systemd-cryptsetup, the TPM refusing and no agent to ask a code,
		// fails at once: its failure says so.
		{Path: noCodeDir[1:] + "/etc/systemd/system/systemd-cryptsetup@root.service.d/osixia-atoll.conf", Content: "[Unit]\nOnFailure=osixia-atoll-no-code.service\n"},
		{Path: noCodeDir[1:] + "/usr/lib/systemd/system/osixia-atoll-no-code.service", Content: "[Unit]\n" +
			"Description=Osixia Atoll cannot open this computer without its TPM\nDefaultDependencies=no\n\n" +
			"[Service]\nType=oneshot\nStandardOutput=tty\nTTYPath=/dev/console\nTimeoutStartSec=infinity\n" +
			"ExecStart=/usr/bin/cat " + noCodeText + "\nExecStart=/usr/bin/sleep 60\nExecStart=/usr/bin/systemctl poweroff\n"},
		{Path: noCodeDir[1:] + noCodeText, Content: noCodeMessage},
		// osixia-atoll-agent knows it runs on our ISO (ARCHITECTURE.md 2.1),
		// and says when it serves (READY=1, notifyReady): there it waits for
		// no session before, unlike in an added session, where the sessions
		// wait for it (Before=systemd-user-sessions.service) and it stays
		// Type=simple. Before it, by a unit of its own (sealDisksUnit), and
		// so before it writes anything in the TPM, the sealing of the disks.
		// Once its start is confirmed, the dbx of the version
		// (osixia-atoll-dbx.service). The USB controllers kept for the USB
		// VM before, by a unit of its own, ahead of the lock of the modules
		// (modulesLockFiles).
		{Path: "usr/lib/systemd/system/osixia-atoll-agent.service.d/osixia-atoll-iso.conf", Content: "[Unit]\nWants=osixia-atoll-system-fetch.socket osixia-atoll-mdm-fetch.socket osixia-atoll-dbx.service " + sealDisksUnit + "\n" +
			"After=osixia-atoll-system-fetch.socket osixia-atoll-mdm-fetch.socket " + sealDisksUnit + "\n[Service]\nType=notify\nEnvironment=OSIXIA_ATOLL_INSTALLATION=iso\n"},
		// At the first start the TPM cleared and root sealed again by its
		// key, then root bound to Secure Boot once it is active under the
		// product's keys (diskseal.go of the agent, ARCHITECTURE.md 6.0.1,
		// « Premier démarrage »). Wanted by osixia-atoll-agent, its failure
		// said in the journal and by the start window without holding Atoll;
		// a oneshot inactive once over, run again by each start of the
		// agent, a restart included, which reads its marks. Never by hand,
		// while the agent runs. With osixia-atoll-dbx and
		// osixia-atoll-root-lock, the only unit and profile given the key of
		// root, the LUKS header of root and the TPM (ARCHITECTURE.md 10,
		// « Services »), its profile in complain mode until tried, « - »
		// letting it run without. Root read-only but for its marks, the lock
		// of the locks of root and those of cryptsetup; no network, by its
		// address families: not PrivateNetwork=, which remounts /sys, where
		// it reads the variables of the firmware and the measures.
		{Path: "usr/lib/systemd/system/" + sealDisksUnit, Content: "[Unit]\n" +
			"Description=Seal the disks of Osixia Atoll to the start\n" +
			"RefuseManualStart=yes\n" +
			"ConditionKernelCommandLine=!" + InstallFlag + "\n\n" +
			"[Service]\nType=oneshot\nExecStart=/usr/libexec/osixia-atoll/osixia-atoll-agent --seal-disks --installation=iso\n" +
			"TimeoutStartSec=2min\nUMask=0077\nNoNewPrivileges=yes\nAppArmorProfile=-osixia-atoll-seal-disks\n" +
			"CapabilityBoundingSet=CAP_SYS_ADMIN CAP_IPC_LOCK CAP_DAC_OVERRIDE\n" +
			"ProtectSystem=strict\nReadWritePaths=/run/osixia-atoll " + rootLocksLock + " -/run/cryptsetup\n" +
			"PrivateTmp=yes\nProtectHome=yes\nRestrictAddressFamilies=AF_UNIX\n" +
			"ProtectHostname=yes\nProtectKernelLogs=yes\nProtectKernelModules=yes\nProtectKernelTunables=yes\nProtectControlGroups=yes\n" +
			"RestrictRealtime=yes\nRestrictNamespaces=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nSystemCallArchitectures=native\n" +
			"SystemCallFilter=~@module @raw-io @reboot @swap @clock @cpu-emulation @debug @obsolete\nSystemCallErrorNumber=EPERM\n"},
		// On a computer installed with an authenticated disk alone, whose
		// mount of data requires it, in the /etc of root: root and data open
		// with their integrity and its journal, or data does not mount and
		// Atoll does not start (authenticated_disk.go of the agent, ARCHITECTURE.md
		// 6.0.1, « Chiffrement authentifié »). Before local-fs.target, so
		// before AppArmor loads any profile: none here, held by its unit
		// alone. It only reads the tables of the device mapper.
		{Path: "usr/lib/systemd/system/" + checkDisksUnit, Content: "[Unit]\n" +
			"Description=Check that the disks of Osixia Atoll are authenticated\n" +
			"DefaultDependencies=no\nRefuseManualStart=yes\n" +
			"After=systemd-cryptsetup@osixia\\x2datoll\\x2ddata.service\n" +
			"Before=local-fs.target shutdown.target\nConflicts=shutdown.target\n" +
			"ConditionKernelCommandLine=!" + InstallFlag + "\n\n" +
			"[Service]\nType=oneshot\nRemainAfterExit=yes\n" +
			"ExecStart=/usr/libexec/osixia-atoll/osixia-atoll-agent --check-disks --installation=iso\n" +
			"TimeoutStartSec=1min\nUMask=0077\nNoNewPrivileges=yes\nCapabilityBoundingSet=CAP_SYS_ADMIN\n" +
			"ProtectSystem=strict\nProtectHome=yes\nRestrictAddressFamilies=AF_UNIX\n" +
			"ProtectHostname=yes\nProtectKernelLogs=yes\nProtectKernelModules=yes\nProtectKernelTunables=yes\nProtectControlGroups=yes\n" +
			"RestrictRealtime=yes\nRestrictNamespaces=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nSystemCallArchitectures=native\n" +
			"SystemCallFilter=~@module @raw-io @reboot @swap @clock @cpu-emulation @debug @obsolete\nSystemCallErrorNumber=EPERM\n"},
		// The lock of the locks of root (root_lock.go of the agent), made
		// at the start of the computer for the sealing to write it, its
		// root read-only.
		{Path: "usr/lib/tmpfiles.d/osixia-atoll-root-lock.conf", Content: "f " + rootLocksLock + " 0600 root root -\n"},
		// The new version is confirmed only once Atoll serves.
		{Path: "usr/lib/systemd/system/osixia-atoll-boot-ok.service", Content: "[Unit]\n" +
			"Description=Osixia Atoll is running\n" +
			"Requires=osixia-atoll-agent.service\nAfter=osixia-atoll-agent.service\nBefore=boot-complete.target\n" +
			// Nor on the system of the installation, where the agent does not run.
			"ConditionKernelCommandLine=!" + InstallFlag + "\n\n" +
			"[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n"},
		{Path: "usr/lib/systemd/system/boot-complete.target.requires/osixia-atoll-boot-ok.service", Link: "../osixia-atoll-boot-ok.service"},
		// A failed agent cancels the boot-complete job, including any job
		// timeout. Start the timer independently in the trial transaction.
		{Path: "usr/lib/systemd/system/systemd-bless-boot.service.d/osixia-atoll.conf", Content: "[Unit]\nWants=osixia-atoll-boot-timeout.timer\nAfter=osixia-atoll-boot-timeout.timer\n\n" +
			"[Service]\nExecStartPost=/usr/bin/systemctl --no-block stop osixia-atoll-boot-timeout.timer\n"},
		{Path: "usr/lib/systemd/system/osixia-atoll-boot-timeout.timer", Content: "[Unit]\nDescription=Limit an Osixia Atoll trial boot\nDefaultDependencies=no\nConflicts=shutdown.target\nBefore=shutdown.target boot-complete.target\n" +
			"ConditionKernelCommandLine=ostree\nConditionKernelCommandLine=!" + InstallFlag + "\nConditionPathExistsGlob=/sys/firmware/efi/efivars/LoaderBootCountPath-*\n\n" +
			fmt.Sprintf("[Timer]\nOnBootSec=%dmin\nAccuracySec=1s\n", policy.DefaultUpdateBootMinutes)},
		{Path: "usr/lib/systemd/system/osixia-atoll-boot-timeout.service", Content: "[Unit]\nDescription=Restart after an unconfirmed Osixia Atoll boot\nDefaultDependencies=no\nRefuseManualStart=yes\nSuccessAction=reboot-force\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n"},
		{Path: "usr/lib/systemd/system.conf.d/osixia-atoll-watchdog.conf", Content: "[Manager]\nRuntimeWatchdogSec=30s\nRebootWatchdogSec=2min\n"},
	}, append(append(append(append(sessionFiles(), append(kvmFiles(), modulesLockFiles()...)...), auditFiles()...), hardenedFiles()...), eraseFiles()...)...)
}

func (r *Runner) installFiles(ctx context.Context, w Work, in string, files []treeFile) error {
	stage := filepath.Join(w.Stage(), "tree")
	if err := os.RemoveAll(stage); err != nil {
		return err
	}
	for _, f := range files {
		p := filepath.Join(stage, f.Path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if f.Link != "" {
			if err := os.Symlink(f.Link, p); err != nil {
				return err
			}
			continue
		}
		if err := os.WriteFile(p, []byte(f.Content), 0o644); err != nil {
			return err
		}
	}
	if err := r.Run(ctx, "cp", "-rT", "--no-preserve=ownership", stage, w.Host(in)); err != nil {
		return err
	}
	return os.RemoveAll(stage)
}

var errNoBuild = errors.New("no system built in this work directory: run build first")

// Check the assembled tree as well as the package conflict: a distribution
// update could move the driver or its credential requirement to another package.
func checkLibvirtDrivers(tree string) error {
	for _, path := range []string{
		"usr/lib/x86_64-linux-gnu/libvirt/connection-driver/libvirt_driver_secret.so",
		"usr/lib/systemd/system/libvirtd.service.d/10-secret.conf",
	} {
		if _, err := os.Lstat(filepath.Join(tree, path)); err == nil {
			return fmt.Errorf("unexpected libvirt secret driver file in system tree: %s", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
