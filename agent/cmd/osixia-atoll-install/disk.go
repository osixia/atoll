package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/osixia/atoll/contracts/installmedia"
)

// part is a partition made by systemd-repart.
type part struct {
	Node string // its device
	UUID string // its GPT partition UUID
}

// partition makes the default partitioning on an empty disk and returns
// each partition by its label ("esp" for the EFI one).
func partition(ctx context.Context, disk string) (map[string]part, error) {
	return repart(ctx, disk, "", false)
}

// partitionEncrypted is partition with root and data in LUKS2, opened by
// the contents of keyFile (ARCHITECTURE.md 6.0.1).
func partitionEncrypted(ctx context.Context, disk, keyFile string) (map[string]part, error) {
	if keyFile == "" {
		return nil, errors.New("no key file")
	}
	return repart(ctx, disk, keyFile, false)
}

// repart makes the partitions; bare, root and data left without a
// format, for partitionAuthenticated.
func repart(ctx context.Context, disk, keyFile string, bare bool) (map[string]part, error) {
	defs := filepath.Join(work, "repart.d")
	if err := os.MkdirAll(defs, 0o700); err != nil {
		return nil, err
	}
	files := map[string]string{
		"10-esp.conf": fmt.Sprintf("[Partition]\nType=esp\nFormat=vfat\nSizeMinBytes=%d\nSizeMaxBytes=%d\n", espSize, espSize),
		// ext4 with fs-verity, which the signed tree needs (ARCHITECTURE.md 13.3).
		"20-root.conf": fmt.Sprintf("[Partition]\nType=root-x86-64\nLabel=%s\nFormat=ext4\nSizeMinBytes=%d\nSizeMaxBytes=%d\n", rootLabel, rootSize, rootSize),
		// The swap, neither formatted nor of the swap type, which systemd
		// would turn on by itself unencrypted: encrypted at each start by a
		// key drawn then (swapEncrypted).
		"25-swap.conf": fmt.Sprintf("[Partition]\nType=linux-generic\nLabel=%s\nSizeMinBytes=%d\nSizeMaxBytes=%d\n", swapLabel, swapSize, swapSize),
		"30-data.conf": fmt.Sprintf("[Partition]\nType=linux-generic\nLabel=%s\nFormat=ext4\nSizeMinBytes=%d\n", dataLabel, minDataSize),
	}
	if keyFile != "" {
		for _, name := range []string{"20-root.conf", "30-data.conf"} {
			files[name] += "Encrypt=key-file\n"
		}
	}
	if bare {
		for _, name := range []string{"20-root.conf", "30-data.conf"} {
			files[name] = strings.Replace(files[name], "Format=ext4\n", "", 1)
		}
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(defs, name), []byte(content), 0o600); err != nil {
			return nil, err
		}
	}
	var out bytes.Buffer
	args := []string{"--empty=require", "--dry-run=no", "--definitions=" + defs, "--json=short"}
	if keyFile != "" {
		args = append(args, "--key-file="+keyFile)
	}
	cmd := exec.CommandContext(ctx, "systemd-repart", append(args, disk)...)
	cmd.Env = append(os.Environ(), "SYSTEMD_REPART_MKFS_OPTIONS_EXT4=-O verity")
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("systemd-repart: %w", err)
	}
	if err := runCmd(ctx, "udevadm", "settle", "--timeout=30"); err != nil {
		return nil, err
	}
	return repartNodes(out.Bytes(), disk)
}

// partitionOf distinguishes a partition from another disk with the same
// prefix. Linux separates the number with p when the disk ends in a digit.
func partitionOf(disk, node string) bool {
	if disk == "" {
		return false
	}
	if last := disk[len(disk)-1]; last >= '0' && last <= '9' {
		disk += "p"
	}
	number, ok := strings.CutPrefix(node, disk)
	return ok && partitionNumber.MatchString(number)
}

var partitionNumber = regexp.MustCompile(`^[1-9][0-9]*$`)

// repartNodes reads the partitions systemd-repart made, keeping only those
// of disk.
func repartNodes(b []byte, disk string) (map[string]part, error) {
	var parts []struct {
		Type  string `json:"type"`
		Label string `json:"label"`
		UUID  string `json:"uuid"`
		Node  string `json:"node"`
	}
	if err := json.Unmarshal(b, &parts); err != nil {
		return nil, fmt.Errorf("systemd-repart: %w", err)
	}
	nodes := map[string]part{}
	seen := map[string]bool{}
	for _, p := range parts {
		if !partitionOf(disk, p.Node) {
			return nil, fmt.Errorf("systemd-repart: partition %q not on %s", p.Node, disk)
		}
		key := p.Label
		if strings.HasPrefix(p.Type, "esp") {
			key = "esp"
		}
		if !uuidPattern.MatchString(p.UUID) {
			return nil, fmt.Errorf("systemd-repart: partition %q: UUID %q", p.Node, p.UUID)
		}
		if seen[p.Node] || seen[p.UUID] || nodes[key].Node != "" {
			return nil, fmt.Errorf("systemd-repart: duplicate partition %q", p.Node)
		}
		seen[p.Node], seen[p.UUID] = true, true
		nodes[key] = part{Node: p.Node, UUID: p.UUID}
	}
	for _, k := range []string{"esp", rootLabel, swapLabel, dataLabel} {
		if nodes[k].Node == "" {
			return nil, fmt.Errorf("systemd-repart: no partition %s", k)
		}
	}
	return nodes, nil
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// On encrypted boots the ESP designator may stay tentative in systemd
// after the initramfs hands over. Pin the partition we just created in
// the deployment's /etc, preserving the mount options of the signed tree.
func espMount(etc, uuid string) error {
	if !uuidPattern.MatchString(uuid) {
		return errors.New("invalid EFI partition UUID")
	}
	path := filepath.Join(etc, "fstab")
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	const source = "/dev/disk/by-designator/esp"
	lines := strings.Split(string(b), "\n")
	found := false
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") || fields[1] != "/efi" {
			continue
		}
		if found || len(fields) < 4 || fields[0] != source || fields[2] != "vfat" {
			return errors.New("unexpected EFI mount")
		}
		lines[i] = strings.Replace(line, source, "/dev/disk/by-partuuid/"+uuid, 1)
		found = true
	}
	if !found {
		return errors.New("missing EFI mount")
	}
	return writeFile(path, []byte(strings.Join(lines, "\n")))
}

// dataMount writes in the /etc of the deployment, which OSTree carries from
// one deployment to the next, the mount of data on /var/lib/osixia-atoll
// (ARCHITECTURE.md 6.0, « Découpage »): by the UUID of its partition, never
// its label, which a disk plugged in may carry too. osixia-atoll-agent
// requires it through its StateDirectory: without data, it does not start,
// rather than writing the state of Atoll on root.
func dataMount(etc, uuid string) error {
	return writeDataMount(etc, dataMountUnit("/dev/disk/by-partuuid/"+uuid))
}

// dataVolume is the name of the opened data volume.
const dataVolume = "osixia-atoll-data"

// dataKeyFile is where the key of data is, in the /etc of root
// (ARCHITECTURE.md 6.0.1, « Liaison au TPM »): systemd's place for the
// keys of volumes, carried by OSTree from one deployment to the next with
// the crypttab that names it, never on data itself.
const dataKeyFile = "/etc/cryptsetup-keys.d/" + dataVolume + ".key"

// dataMountEncrypted is dataMount for data in LUKS2: its crypttab entry,
// by the UUID of its partition, opened by its key in root, and its mount.
func dataMountEncrypted(etc, uuid string) error {
	if err := writeFile(filepath.Join(etc, "crypttab"), []byte(dataCrypttab(uuid))); err != nil {
		return err
	}
	return writeDataMount(etc, dataMountUnit("/dev/mapper/"+dataVolume))
}

func dataCrypttab(uuid string) string {
	return "# Written by osixia-atoll-install: the data volume of this computer, opened by its key\n" +
		"# in root, never by the TPM nor a typed code (ARCHITECTURE.md 6.0.1, « Liaison au TPM »).\n" +
		dataVolume + " /dev/disk/by-partuuid/" + uuid + " " + dataKeyFile + " headless\n"
}

// swapVolume is the name of the opened swap, swapUnit its unit.
const (
	swapVolume = "osixia-atoll-swap"
	swapUnit   = `dev-mapper-osixia\x2datoll\x2dswap.swap`
)

// swapEncrypted writes in the /etc of the deployment the swap of this
// computer (ARCHITECTURE.md 6.0.1, « Rien de ce qu’une personne laisse… »),
// with the strengthened chain or not: its crypttab entry, by the UUID of its
// partition, encrypted by a key drawn at each start and never kept, then
// formatted (swap), and its unit. What the swap holds is lost at each stop.
func swapEncrypted(etc, uuid string) error {
	if !uuidPattern.MatchString(uuid) {
		return fmt.Errorf("swap partition UUID %q", uuid)
	}
	crypttab := filepath.Join(etc, "crypttab")
	before, err := os.ReadFile(crypttab)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeFile(crypttab, append(before, swapCrypttab(uuid)...)); err != nil {
		return err
	}
	unit := "# Written by osixia-atoll-install: the swap of this computer, encrypted anew at each start.\n" +
		"[Unit]\nDescription=Osixia Atoll swap\n\n[Swap]\nWhat=/dev/mapper/" + swapVolume + "\n\n[Install]\nWantedBy=swap.target\n"
	if err := writeFile(filepath.Join(etc, "systemd/system", swapUnit), []byte(unit)); err != nil {
		return err
	}
	wants := filepath.Join(etc, "systemd/system/swap.target.wants")
	if err := os.MkdirAll(wants, 0o755); err != nil {
		return err
	}
	return os.Symlink("../"+swapUnit, filepath.Join(wants, swapUnit))
}

func swapCrypttab(uuid string) string {
	return "# Written by osixia-atoll-install: the swap, encrypted by a key drawn at each start.\n" +
		swapVolume + " /dev/disk/by-partuuid/" + uuid + " /dev/urandom swap,plain,cipher=aes-xts-plain64,size=512,sector-size=4096\n"
}

func writeDataMount(etc, unit string) error {
	if err := writeFile(filepath.Join(etc, "systemd/system", dataUnit), []byte(unit)); err != nil {
		return err
	}
	wants := filepath.Join(etc, "systemd/system/local-fs.target.wants")
	if err := os.MkdirAll(wants, 0o755); err != nil {
		return err
	}
	return os.Symlink("../"+dataUnit, filepath.Join(wants, dataUnit))
}

// checkDisksUnit checks, in the signed tree, that root and data are open
// with their integrity and its journal (osixia-atoll-agent --check-disks,
// system-builder).
const checkDisksUnit = "osixia-atoll-check-disks.service"

// dataMountAuthenticated is dataMountEncrypted for an authenticated disk:
// data mounts only once checkDisksUnit found root and data so. The mount,
// in the /etc of root, itself authenticated, is what holds the computer to
// it (ARCHITECTURE.md 6.0.1, « Chiffrement authentifié »).
func dataMountAuthenticated(etc, uuid string) error {
	if err := dataMountEncrypted(etc, uuid); err != nil {
		return err
	}
	unit := dataMountUnit("/dev/mapper/" + dataVolume)
	const before = "Before=local-fs.target\n"
	return writeFile(filepath.Join(etc, "systemd/system", dataUnit),
		[]byte(strings.Replace(unit, before, before+"Requires="+checkDisksUnit+"\nAfter="+checkDisksUnit+"\n", 1)))
}

func dataMountUnit(what string) string {
	return "# Written by osixia-atoll-install: the data partition of this computer.\n" +
		"[Unit]\nDescription=Osixia Atoll data\nBefore=local-fs.target\n\n" +
		"[Mount]\nWhat=" + what + "\nWhere=" + dataDir + "\nType=ext4\nOptions=nodev,nosuid,noexec\n\n" +
		"[Install]\nWantedBy=local-fs.target\n"
}

// bootFiles puts systemd-boot, as the removable media boot file which the
// firmware starts without a boot entry, and the UKI of slot a on the EFI
// partition: systemd-boot signed by the product's db when the tree has it
// (system-builder), which starts with or without Secure Boot. loader.conf
// goes once the keys are enrolled (withoutLoaderConf).
func bootFiles(esp string, uki installmedia.UKI, source string) error {
	stage, err := os.MkdirTemp(esp, ".uki-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	staged := filepath.Join(stage, uki.Name)
	if err := copyFile(source, staged); err != nil {
		return err
	}
	if err := checkSHA256(staged, uki.SHA256); err != nil {
		return err
	}
	loader := systemdBoot
	if _, err := os.Stat(systemdBoot + ".signed"); err == nil {
		loader = systemdBoot + ".signed"
	}
	if err := copyFile(loader, filepath.Join(esp, "EFI/BOOT/BOOTX64.EFI")); err != nil {
		return err
	}
	dest := filepath.Join(esp, "EFI/Linux", uki.Name)
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	if err := os.Rename(staged, dest); err != nil {
		return err
	}
	if err := noRandomSeed(esp); err != nil {
		return err
	}
	return writeFile(filepath.Join(esp, loaderConf), []byte(installmedia.LoaderConf))
}

// loaderConf is the settings of systemd-boot on the EFI partition.
const loaderConf = "loader/loader.conf"

// noRandomSeed keeps systemd-boot from writing a random seed, unsigned, at
// each start, on the EFI partition, and systemd-stub from the boot secret it
// draws from it: read-only, the file is neither renewed nor used
// (ARCHITECTURE.md 6.0.1, « Rien de repris de la partition EFI »).
func noRandomSeed(esp string) error {
	path := filepath.Join(esp, "loader/random-seed")
	if err := writeFile(path, nil); err != nil {
		return err
	}
	// vfat has one read-only attribute: no write bit at all, the others
	// left as they are.
	if err := os.Chmod(path, 0o555); err != nil {
		return err
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o222 != 0 {
		return fmt.Errorf("%s: still writable", path)
	}
	return nil
}

// withoutLoaderConf removes loader.conf, unsigned, once Secure Boot is to be
// on: systemd-boot then starts without waiting and edits no command line of
// a signed UKI by itself (ARCHITECTURE.md 6.0.1, « Chargeur sans éditeur »).
func withoutLoaderConf(esp string) error {
	return os.Remove(filepath.Join(esp, loaderConf))
}
