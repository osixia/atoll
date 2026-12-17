package system

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/osixia/atoll/contracts/installmedia"
)

// The ISO (ARCHITECTURE.md 6.0, « Ce que démarre l’ISO ») starts the same
// signed system as the one it installs: an erofs image of the version's
// tree, checked block by block by dm-verity, whose root hash is in the
// fixed command line of the installation UKI. The UKI is signed by none of
// the system's boot keys, so that it never starts on an installed computer
// whose TPM would open root and data. The ISO also carries the version's
// OSTree repository, from which the installer deploys.
//
// It is a hybrid image: ISO 9660 for the repository, and a GPT whose
// appended partitions are the EFI partition (the UKI as the removable
// media boot file), the erofs image and its verity tree, with the types
// systemd discovers on the disk it started from.

// isoPackages are the build tree's tools for the ISO; installed when the
// ISO is made, so that a build tree made before has them too.
var isoPackages = []string{"xorriso", "erofs-utils", "cryptsetup-bin", "fdisk"}

// GPT partition types of the Discoverable Partitions Specification.
const (
	rootTypeX86       = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709"
	rootVerityTypeX86 = "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5"
)

// ISOLabel is the ISO 9660 volume label.
const ISOLabel = "OSIXIA_ATOLL"

// Inside the build tree.
const (
	InISO              = "/work/iso"
	InInstallInitramfs = "/work/initramfs-install.img"
)

// ISOName is the file of a version's ISO.
func ISOName(version string) string {
	return fmt.Sprintf("osixia-atoll-%s.iso", version)
}

// InstallFlag on the command line starts the installer's unit; only the
// installation UKI has it.
const InstallFlag = "osixia-atoll.install"

// InstallCommandLine is the fixed command line of the installation UKI:
// the root found by systemd on the disk the UKI started from, checked by
// dm-verity against the root hash, with a memory overlay for the writes,
// the installer asked for, and the place of an organization's root hash,
// filled with zeros, that osixia-atoll-org fills in an organization's ISO.
func InstallCommandLine(rootHash, extra string) string {
	args := []string{"roothash=" + rootHash, "systemd.volatile=overlay", InstallFlag,
		installmedia.OrganizationArg + installmedia.NoOrganization, "quiet"}
	if extra = strings.TrimSpace(extra); extra != "" {
		args = append(args, extra)
	}
	return strings.Join(args, " ")
}

var rootHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// isoPartition is an appended partition of the ISO: its type and its
// content, a file or a --interval of xorriso.
type isoPartition struct {
	Number int
	Type   string
	Source string
}

// isoCommand is the xorriso command making the ISO of the files of its
// ISO 9660 filesystem and of its appended partitions, the EFI partition
// being the second: the same for Osixia's ISO and an organization's.
func isoCommand(iso, files string, parts []isoPartition) []string {
	args := []string{"xorriso", "-as", "mkisofs", "-o", iso,
		"-V", ISOLabel, "-iso-level", "3", "-R", "-J", "-joliet-long",
		"-partition_offset", "16", "-appended_part_as_gpt"}
	for _, p := range parts {
		args = append(args, "-append_partition", fmt.Sprint(p.Number), p.Type, p.Source)
	}
	return append(args, "-e", "--interval:appended_partition_2:all::", "-no-emul-boot", files)
}

// makeInstallInitramfs makes the installation's initramfs, by the tree's
// dracut like the system's and at the same moment, before the tree takes
// the OSTree layout: the verity root found by systemd, without OSTree. It
// stays out of the commit.
func makeInstallInitramfs(ctx context.Context, r *Runner, w Work, kver string) error {
	args := append([]string{"dracut", "--tmpdir", "/tmp", "--force", "--no-hostonly",
		"--omit", "ostree", "--add", "systemd-veritysetup"}, initramfsTrim...)
	if err := r.Chroot(ctx, w.Host(InTree), append(args, "--kver", kver, "/initramfs-install.img")...); err != nil {
		return err
	}
	return r.Run(ctx, "mv", w.Host(filepath.Join(InTree, "initramfs-install.img")), w.Host(InInstallInitramfs))
}

// installMasked are units of the signed tree that the system of the
// installation never starts, masked in its /etc alone, the installed
// system untouched: the EFI partition of the key, which systemd would
// mount and whose check fails on the ISO, and what serves an installed
// system only. Those of libvirt are found by their names (installMasked
// below).
var installMasked = []string{
	"boot.mount", "boot.automount", "efi.mount", "efi.automount",
	"systemd-boot-update.service", "systemd-boot-random-seed.service",
	"e2scrub_reap.service",
}

// libvirtUnit tells a unit of libvirt: its daemons, their sockets, and the
// guests it would start or stop, of no use to the installer.
func libvirtUnit(name string) bool {
	return strings.HasPrefix(name, "libvirt") || strings.HasPrefix(name, "virt")
}

// maskInstallUnits masks installMasked and the units of libvirt in the
// /etc of the system of the installation.
func maskInstallUnits(ctx context.Context, r *Runner, w Work, live string) error {
	units := append([]string(nil), installMasked...)
	entries, err := os.ReadDir(w.Host(filepath.Join(live, "usr/lib/systemd/system")))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if libvirtUnit(e.Name()) {
			units = append(units, e.Name())
		}
	}
	dir := filepath.Join(live, "etc/systemd/system")
	if err := r.Chroot(ctx, w.Builder(), "mkdir", "-p", dir); err != nil {
		return err
	}
	for _, u := range units {
		if err := r.Chroot(ctx, w.Builder(), "ln", "-sfn", "/dev/null", filepath.Join(dir, u)); err != nil {
			return err
		}
	}
	return nil
}

// systemManifest is the manifest of the version just committed.
func systemManifest(ctx context.Context, r *Runner, w Work, version string) ([]byte, error) {
	b := w.Builder()
	commit, err := r.Output(ctx, b, "ostree", "rev-parse", "--repo="+InRepo, Ref)
	if err != nil {
		return nil, err
	}
	m := installmedia.Manifest{Version: version, OS: OS, Ref: Ref, Commit: strings.TrimSpace(commit), UKIs: map[string]installmedia.UKI{}}
	for _, slot := range Slots {
		name := installmedia.UKIName(version, slot)
		out, err := r.Output(ctx, b, "sha256sum", filepath.Join(InOut, name))
		if err != nil {
			return nil, err
		}
		sum, _, _ := strings.Cut(out, " ")
		m.UKIs[slot] = installmedia.UKI{Name: name, SHA256: sum}
	}
	return m.Encode()
}

// writeUpdateManifest publishes the same signed bytes even for builds
// without an ISO. Only the detached signature leaves the signer.
func writeUpdateManifest(ctx context.Context, r *Runner, w Work, manifest []byte, private ed25519.PrivateKey) error {
	sig := ed25519.Sign(private, manifest)
	if err := r.install(ctx, w, filepath.Join(InOut, installmedia.SignatureName), sig, 0o644); err != nil {
		return err
	}
	return r.install(ctx, w, filepath.Join(InOut, installmedia.ManifestName), manifest, 0o644)
}

// copyUpdateFiles takes only this release from the accumulated build output.
func copyUpdateFiles(out, files, version string, withTrust bool) []string {
	args := []string{"cp", filepath.Join(out, installmedia.ManifestName), filepath.Join(out, installmedia.SignatureName),
		filepath.Join(out, installmedia.UKIName(version, "a")), filepath.Join(out, installmedia.UKIName(version, "b"))}
	if withTrust {
		args = append(args, filepath.Join(out, installmedia.TrustName))
	}
	return append(args, filepath.Join(files, installmedia.UKIDir))
}

// makeISO makes the ISO of the version just committed, in InISO.
func makeISO(ctx context.Context, r *Runner, w Work, kver, version, extra string, manifest []byte, withTrust bool) error {
	b := w.Builder()
	if err := r.Chroot(ctx, b, append([]string{"apt-get", "install", "-y", "-q", "--no-install-recommends"}, isoPackages...)...); err != nil {
		return err
	}
	if err := r.RemoveAll(ctx, w.Host(InISO)); err != nil {
		return err
	}
	live := filepath.Join(InISO, "live")
	files := filepath.Join(InISO, "files")
	erofs := filepath.Join(InISO, "root.erofs")
	verity := filepath.Join(InISO, "root.verity")
	rootHash := filepath.Join(InISO, "roothash")
	uki := filepath.Join(InISO, "install.efi")
	repo := filepath.Join(files, "repo")
	modules := filepath.Join(InTree, "usr/lib/modules", kver)
	steps := [][]string{
		{"mkdir", "-p", InISO, files},
		// The system of the installation is the signed commit itself.
		{"ostree", "checkout", "--repo=" + InRepo, Ref, live},
		// Without a deployment, nothing copies the tree's /etc out of /usr.
		{"cp", "-a", filepath.Join(live, "usr/etc"), filepath.Join(live, "etc")},
		// The installed system's EFI partition is not the ISO's.
		{"rm", "-f", filepath.Join(live, "etc/fstab")},
		{"touch", filepath.Join(live, "etc/fstab")},
	}
	for _, s := range steps {
		if err := r.Chroot(ctx, b, s...); err != nil {
			return err
		}
	}
	if err := maskInstallUnits(ctx, r, w, live); err != nil {
		return err
	}
	// What the installer takes from the ISO 9660 filesystem, which nothing
	// checks, is checked against this manifest, in the system of the
	// installation, which dm-verity checks.
	if err := r.installFiles(ctx, w, live, []treeFile{{Path: strings.TrimPrefix(installmedia.Path, "/"), Content: string(manifest)}}); err != nil {
		return err
	}
	steps = [][]string{
		{"mkdir", "-p", filepath.Join(files, installmedia.UKIDir)},
		copyUpdateFiles(InOut, files, version, withTrust),
		{"mkfs.erofs", "--quiet", "-zlz4hc", erofs, live},
		{"veritysetup", "format", "--root-hash-file=" + rootHash, erofs, verity},
		// The repository the installer deploys from: this version alone.
		{"ostree", "init", "--repo=" + repo, "--mode=archive"},
		{"ostree", "pull-local", "--repo=" + repo, InRepo, Ref},
		{"ostree", "summary", "--repo=" + repo, "--update"},
	}
	for _, s := range steps {
		if err := r.Chroot(ctx, b, s...); err != nil {
			return err
		}
	}
	hash, err := os.ReadFile(w.Host(rootHash))
	if err != nil {
		return err
	}
	h := strings.TrimSpace(string(hash))
	if !rootHashPattern.MatchString(h) {
		return fmt.Errorf("root hash %q", h)
	}
	if err := r.Chroot(ctx, b, "ukify", "build",
		"--linux="+filepath.Join(modules, "vmlinuz"), "--initrd="+InInstallInitramfs,
		"--os-release=@"+filepath.Join(InTree, "usr/lib/os-release"),
		"--cmdline="+InstallCommandLine(h, extra),
		"--output="+uki); err != nil {
		return err
	}
	// The EFI partition: the UKI as the removable media boot file, in a
	// FAT image a little larger than it.
	st, err := os.Stat(w.Host(uki))
	if err != nil {
		return err
	}
	espImg := filepath.Join(InISO, "esp.img")
	iso := filepath.Join(InISO, ISOName(version))
	rootUUID, verityUUID := installmedia.PartitionUUIDs(h)
	kib := st.Size()/1024 + 16*1024
	for _, s := range [][]string{
		{"mkfs.vfat", "-C", "-n", "OSIXIA_EFI", espImg, fmt.Sprint(kib)},
		{"mmd", "-i", espImg, "::EFI", "::EFI/BOOT"},
		{"mcopy", "-i", espImg, uki, "::EFI/BOOT/BOOTX64.EFI"},
		isoCommand(iso, files, []isoPartition{{2, "0xef", espImg}, {3, rootTypeX86, erofs}, {4, rootVerityTypeX86, verity}}),
		// xorriso draws the partitions' UUIDs at random.
		{"sfdisk", "--part-uuid", iso, "3", rootUUID},
		{"sfdisk", "--part-uuid", iso, "4", verityUUID},
	} {
		if err := r.Chroot(ctx, b, s...); err != nil {
			return err
		}
	}
	return nil
}
