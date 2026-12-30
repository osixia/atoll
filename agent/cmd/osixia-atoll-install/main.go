// Command osixia-atoll-install installs the system of Osixia Atoll's ISO on
// this computer (ARCHITECTURE.md 6.0, « Ce que démarre l’ISO »). Its unit
// starts it as root only when the command line has osixia-atoll.install,
// which only the installation UKI has: in the signed tree of every computer,
// it does nothing on an installed one.
//
// It checks everything before writing anything: the version on the ISO
// against the manifest of the system of the installation, which dm-verity
// checks; the organization file; the disk, chosen in the window or the one
// empty disk with an organization file. Then it partitions the disk (EFI
// partition, root, data), in LUKS2 with the strengthened chain (encrypt.go),
// deploys the commit pulled from the ISO's repository with its objects
// checked, enables fs-verity on it, notes in it the data partition by its
// UUID, puts systemd-boot and the UKI of slot a on the EFI partition, and
// with the chain enrolls the product's Secure Boot keys last.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/isletupdate"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
	"github.com/osixia/atoll/contracts/installmedia"
)

// Kept equal to those of system-builder (build.go, iso.go).
const (
	installFlag = "osixia-atoll.install"
	isoLabel    = "OSIXIA_ATOLL"
	rootLabel   = "osixia-atoll-root"
	dataLabel   = "osixia-atoll-data"
	swapLabel   = "osixia-atoll-swap"
)

// Sizes of the default partitioning (ARCHITECTURE.md 6.0, « Découpage »).
const (
	espSize     = 1 << 30
	rootSize    = 16 << 30
	minDataSize = 8 << 30
	maxSwapSize = 32 << 30
)

// swapSize is the swap of this computer: as much as its memory, up to
// maxSwapSize (checkMemory); 8 GiB, the least memory, until read.
var swapSize int64 = memoryAsked << 30

// minDisk is the smallest disk the default partitioning fits on.
func minDisk() int64 { return espSize + rootSize + swapSize + minDataSize + 64<<20 }

const (
	work        = "/run/osixia-atoll-install"
	dataDir     = "/var/lib/osixia-atoll"
	dataUnit    = `var-lib-osixia\x2datoll.mount`
	systemdBoot = "/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
)

func main() {
	restart, err := run(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, "osixia-atoll-install:", err)
		os.Exit(1)
	}
	// Done, or turned off from the repair: the computer restarts on the
	// installed system with the strengthened chain (bootentry.go), turns
	// off otherwise (ARCHITECTURE.md 6.0, « Fin de l'installation »).
	action := "poweroff"
	if restart {
		action = "reboot"
	}
	if err := exec.Command("systemctl", action).Run(); err != nil {
		fmt.Fprintln(os.Stderr, "osixia-atoll-install:", action+":", err)
		os.Exit(1)
	}
}

func say(format string, a ...any) { fmt.Printf("osixia-atoll-install: "+format+"\n", a...) }

// run installs, or repairs, and tells whether the computer restarts
// rather than turns off at the end.
func run(ctx context.Context) (bool, error) {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return false, err
	}
	if !hasFlag(string(cmdline), installFlag) {
		return false, errors.New("not started by the installation UKI: nothing done")
	}
	if os.Geteuid() != 0 {
		return false, errors.New("must run as root")
	}
	w := newWindow()
	closeWindow, served, err := w.serve()
	if err != nil {
		return false, fmt.Errorf("the window's socket: %w", err)
	}
	defer closeWindow()
	if err := install(ctx, w, string(cmdline)); err != nil {
		if errors.Is(err, errPowerOff) {
			return false, nil
		}
		w.stop(err)
		// The window says why; the person turns the computer off from it.
		if served {
			fmt.Fprintln(os.Stderr, "osixia-atoll-install:", err)
			<-ctx.Done()
		}
		return false, err
	}
	w.update(func(s *installv1.State) { s.Phase, s.Percent = installv1.Phase_PHASE_DONE, 100 })
	st, _ := w.snapshot()
	if st.Restart {
		say("done: the computer restarts on the installed system")
	} else {
		say("done: the computer turns off, remove the key and start it again")
	}
	// The window counts down before the computer restarts or turns off, or
	// does it at once; without a window, at once.
	if served {
		wait := time.NewTimer(offAfter(st))
		defer wait.Stop()
		select {
		case <-w.off:
		case <-wait.C:
		}
	}
	return st.Restart, nil
}

// offAfter is a little longer than the countdown of the window
// (install-page.tsx), which says it restarts or turns off: longer when its
// end also warns of a weaker protection.
func offAfter(st *installv1.State) time.Duration {
	if st.Organization != nil && !st.Strong && !st.Repaired {
		return 62 * time.Second
	}
	return 17 * time.Second
}

// The parts of the installation, as the window shows them in turn.
const (
	partDisk   = 0
	partCopy   = 25
	partVerify = 50
	partBoot   = 75
)

// install checks everything, asks the window for the choices when there
// is no organization file, then installs.
func install(ctx context.Context, w *window, cmdline string) error {
	f, err := os.Open(installmedia.Path)
	if err != nil {
		return err
	}
	m, err := installmedia.Decode(f)
	f.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", installmedia.Path, err)
	}
	say("version %s", m.Version)
	if err := runCmd(ctx, "udevadm", "settle", "--timeout=30"); err != nil {
		return err
	}
	iso, err := filepath.EvalSymlinks("/dev/disk/by-label/" + isoLabel)
	if err != nil {
		return stopped(installv1.StopKind_STOP_KIND_KEY, "La clé d’installation n’est pas lisible",
			"Branchez-la directement sur l’ordinateur, sans rallonge, puis recommencez.", fmt.Errorf("the ISO's filesystem (%s): %w", isoLabel, err))
	}
	isoDisk, err := diskOf(filepath.Base(iso))
	if err != nil {
		return err
	}
	// The organization file, sealed in an organization's ISO or beside it
	// on another key, checked before anything is written, as everything
	// else.
	seal, err := openSealed(ctx, cmdline, isoDisk)
	if err != nil {
		return stopped(installv1.StopKind_STOP_KIND_KEY, "La clé d’installation est abîmée",
			"Le fichier d’organisation qu’elle contient ne se vérifie pas, ou demande une version plus récente d’Osixia Atoll. Refaites la clé d’installation, puis recommencez.", err)
	}
	defer seal.Close()
	var sealedFile *candidate
	sealedDir := ""
	if seal != nil {
		sealedFile, sealedDir = seal.File, seal.Dir
		say("organization file sealed in the ISO (%x)", sealedFile.Fingerprint[:8])
	}
	var sources catalogSources
	defer sources.close()
	beside, err := besideFile(ctx, "/sys/block", isoDisk, &sources)
	if err != nil {
		if errors.Is(err, errSeveralFiles) {
			return stopped(installv1.StopKind_STOP_KIND_KEY, "Deux fichiers d’organisation",
				"Les clés USB branchées portent chacune un fichier d’organisation. Ne laissez que la clé du bon fichier, puis redémarrez sur la clé d’installation.", err)
		}
		return stopped(installv1.StopKind_STOP_KIND_ORGANIZATION_FILE, "Ce fichier d’organisation ne convient pas",
			"Le fichier d’organisation de la clé USB ne se vérifie pas, ou demande une version plus récente d’Osixia Atoll. Retirez-la, ou remplacez le fichier, puis recommencez.", err)
	}
	if beside != nil {
		say("organization file beside the ISO (%x)", beside.Fingerprint[:8])
	}
	org, err := organizationFor(sealedFile, beside)
	if err != nil {
		return stopped(installv1.StopKind_STOP_KIND_ORGANIZATION_FILE, "Ce fichier d’organisation ne convient pas",
			"Le fichier de la clé USB n’est pas signé par l’organisation de cette clé d’installation. Retirez-le, ou utilisez la clé d’installation qui va avec, puis recommencez.", err)
	}
	// The export folder beside the file followed, checked before anything
	// is written, copied at the end (keepOrganization).
	export, err := exportOf(org)
	if err != nil {
		return exportStop(org.Sealed, err)
	}
	defer export.Close()
	media := filepath.Join(work, "iso")
	if err := mount(ctx, iso, media, "iso9660", "ro,nodev,nosuid,noexec"); err != nil {
		return err
	}
	defer unmount(media)
	ukis := map[string]string{}
	for slot, u := range m.UKIs {
		p := filepath.Join(media, installmedia.UKIDir, u.Name)
		if err := checkSHA256(p, u.SHA256); err != nil {
			return stopped(installv1.StopKind_STOP_KIND_KEY, "La clé d’installation est abîmée",
				"Une partie du système qu’elle porte ne se vérifie pas. Refaites la clé d’installation, puis recommencez.", fmt.Errorf("UKI of slot %s: %w", slot, err))
		}
		ukis[slot] = p
	}
	if err := checkHardware(); err != nil {
		return err
	}
	// An Osixia Atoll here that the TPM no longer opens: repaired without
	// any secret when it can be (repair.go), or installed anew.
	if repaired, err := offerRepair(ctx, w, isoDisk, org != nil); err != nil || repaired {
		return err
	}
	strong, weaker := systemChain.strong()
	// The plan of the organization file: for an installation, not for the
	// repair above.
	if org != nil {
		if err := checkPlan(org.Plan, strong, weaker); err != nil {
			return err
		}
	}
	if sources.scanErr != nil {
		return catalogStop(sources.scanErr)
	}
	if sealedDir != "" {
		dir := filepath.Join(sealedDir, installmedia.OrganizationCatalogsDir)
		if _, err := os.Lstat(dir); err == nil {
			if err := sources.scan(dir); err != nil {
				return catalogStop(err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return catalogStop(err)
		}
	}
	if !strong {
		say("without the strengthened chain (%s): root and data in clear", weaker)
	}
	// again: the disk holds only an installation cut before its end.
	again := false
	authenticated := authenticate(org != nil && org.AuthenticatedDisk, strong, weaker)
	var target string
	var settings *installv1.Choices
	if org != nil {
		// With an organization file, no question and no erase: its plan says
		// nothing of the disks.
		w.update(func(s *installv1.State) {
			s.Phase, s.Strong, s.FileKey = installv1.Phase_PHASE_INSTALLING, strong, beside != nil || len(sources.mounts) > 0
			s.AuthenticatedDiskMissing = authenticatedDiskMissing(org, strong)
			s.Organization = organizationShown(org, org.Dir)
		})
	}
	found, sequences, err := candidates("/sys/block", isoDisk)
	if err != nil {
		return stopped(installv1.StopKind_STOP_KIND_DISK, "Pas de disque où installer", diskWords(err), err)
	}
	if org != nil {
		if target, err = automaticDisk(ctx, found, func(ctx context.Context, disk string) error {
			err := checkEmpty(ctx, disk)
			if errors.Is(err, errNotEmpty) && unfinished(ctx, "/sys/block", disk) {
				again = true
				return nil
			}
			return err
		}); err != nil {
			return err
		}
	} else {
		disks := offered(ctx, "/sys/block", found)
		w.mu.Lock()
		w.check = func(c *installv1.Choices) error { return checkChoices(c, disks) }
		w.mu.Unlock()
		w.update(func(s *installv1.State) {
			s.Phase, s.Disks, s.Strong = installv1.Phase_PHASE_QUESTIONS, disks, strong
			s.FileKey = len(sources.mounts) > 0
		})
		say("waiting for the choices of the window")
		select {
		case settings = <-w.chosen:
		case <-ctx.Done():
			return ctx.Err()
		}
		target = settings.Disk
		say("chosen: %s, %s, %s, /dev/%s", settings.Language, settings.TimeZone, settings.Keyboard, target)
	}
	w.progress(partDisk)
	isoRepo := filepath.Join(media, installmedia.RepoDir)
	if err := beforeWrite(ctx, m, isoRepo, "/sys/block", isoDisk, target, sequences[target], org != nil, export, &sources, systemChain.checkTPM); err != nil {
		return err
	}
	if again {
		say("/dev/%s holds an installation not finished: begun again", target)
	}
	if again || settings != nil && settings.Erase {
		if err := eraseDisk(ctx, "/sys/block", target); err != nil {
			return err
		}
	}
	if err := checkEmpty(ctx, target); err != nil {
		if org != nil {
			return automaticDiskStop(err)
		}
		return err
	}
	say("installing on /dev/%s", target)
	// With the strengthened chain, root and data in LUKS2: first opened by
	// a random start key, kept in the installation's memory only; then root
	// by a provisional lock in the TPM until the first start clears it and
	// binds root to the start by the key of root, kept in root, data by a
	// random key kept in root (encrypt.go); the start key wiped at the end.
	var parts map[string]part
	var keyFile string
	rootDev, dataDev := "", ""
	if strong {
		if keyFile, err = startKey(filepath.Join(work, "keys")); err != nil {
			return err
		}
		defer wipeFile(keyFile)
		if authenticated {
			say("root and data authenticated, as the organization file asks: every sector written once")
			parts, err = partitionAuthenticated(ctx, "/dev/"+target, keyFile, w.protectProgress)
		} else {
			parts, err = partitionEncrypted(ctx, "/dev/"+target, keyFile)
		}
		if err != nil {
			return written(err)
		}
		if err := provisionalLock(ctx, parts[rootLabel].Node, keyFile); err != nil {
			return written(err)
		}
		var closeRoot, closeData func()
		if rootDev, closeRoot, err = openVolume(ctx, parts[rootLabel].Node, "osixia-atoll-install-root", keyFile); err != nil {
			return written(err)
		}
		defer closeRoot()
		if dataDev, closeData, err = openVolume(ctx, parts[dataLabel].Node, "osixia-atoll-install-data", keyFile); err != nil {
			return written(err)
		}
		defer closeData()
		if authenticated {
			for _, dev := range []string{rootDev, dataDev} {
				if err := runCmd(ctx, "mkfs.ext4", "-q", "-O", "verity", dev); err != nil {
					return written(err)
				}
			}
		}
	} else {
		if parts, err = partition(ctx, "/dev/"+target); err != nil {
			return written(err)
		}
		rootDev, dataDev = parts[rootLabel].Node, parts[dataLabel].Node
	}
	root := filepath.Join(work, "root")
	if err := mount(ctx, rootDev, root, "ext4", ""); err != nil {
		return written(err)
	}
	defer unmount(root)
	w.progress(partCopy)
	deployment, err := deploy(ctx, m, isoRepo, root, func() { w.progress(partVerify) })
	if err != nil {
		return written(err)
	}
	w.progress(partBoot)
	etc := filepath.Join(deployment, "etc")
	if err := espMount(etc, parts["esp"].UUID); err != nil {
		return written(err)
	}
	mountData := dataMount
	if strong {
		mountData = dataMountEncrypted
	}
	if authenticated {
		mountData = dataMountAuthenticated
	}
	if err := mountData(etc, parts[dataLabel].UUID); err != nil {
		return written(err)
	}
	if strong {
		key, err := dataKey(etc)
		if err != nil {
			return written(err)
		}
		if err := enrollKeyFile(ctx, parts[dataLabel].Node, keyFile, key); err != nil {
			return written(err)
		}
		if key, err = rootKey(etc); err != nil {
			return written(err)
		}
		if err := enrollKeyFile(ctx, parts[rootLabel].Node, keyFile, key); err != nil {
			return written(err)
		}
	}
	if err := swapEncrypted(etc, parts[swapLabel].UUID); err != nil {
		return written(err)
	}
	data := filepath.Join(work, "data")
	if err := mount(ctx, dataDev, data, "ext4", "nodev,nosuid,noexec"); err != nil {
		return written(err)
	}
	defer unmount(data)
	if err := isletupdate.OpenState(filepath.Join(data, "agent/islet-updates.json")).Installed(time.Now()); err != nil {
		return written(err)
	}
	regional := settings
	if org != nil {
		regional = planRegional(org.Plan)
	}
	if regional != nil {
		if err := applyChoices(etc, data, regional); err != nil {
			return written(err)
		}
	}
	if org != nil {
		if err := keepUpdateSource(data, org.Plan); err != nil {
			return written(err)
		}
		if err := keepOrganization(ctx, data, org, export, w.exportProgress); err != nil {
			return written(err)
		}
		say("organization file kept for the first start (%x)", org.Fingerprint[:8])
	}
	if err := sources.keep(ctx, data, w.progress); err != nil {
		return written(catalogStop(err))
	}
	esp := filepath.Join(work, "esp")
	if err := mount(ctx, parts["esp"].Node, esp, "vfat", "umask=0077"); err != nil {
		return written(err)
	}
	defer unmount(esp)
	if err := bootFiles(esp, m.UKIs["a"], ukis["a"]); err != nil {
		return written(err)
	}
	syscall.Sync()
	if strong {
		// The start key goes: the TPM alone opens root, and the keys kept
		// in root, data, no code (ARCHITECTURE.md 6.0.1, « Récupération »).
		// A failure leaves a random key that nobody has, lost with the
		// installation's memory.
		for _, l := range []string{rootLabel, dataLabel} {
			if err := killStartKey(ctx, parts[l].Node); err != nil {
				say("start key of %s not wiped: %v", l, err)
			}
		}
		if authenticated {
			if err := finished(ctx, parts[rootLabel].Node); err != nil {
				return written(err)
			}
		}
		// The product's keys last, once the disk is ready: the firmware
		// leaves Setup mode, and the next start is under Secure Boot. A
		// failure leaves the provisional lock, which the first start says.
		if err := systemChain.enrollKeys(systemChain.versionDB()); err != nil {
			say("Secure Boot keys not enrolled: %v", err)
			if org != nil && org.Plan.GetStrengthenedChain() {
				return written(chainLateStop(err))
			}
		} else {
			say("Secure Boot keys enrolled")
			if err := withoutLoaderConf(esp); err != nil {
				say("loader.conf left on the EFI partition: %v", err)
			}
			syscall.Sync()
		}
		// Then a restart on the disk, for the first start to clear the TPM
		// at once (ARCHITECTURE.md 6.0, « Fin de l'installation »); a boot
		// entry not made, the computer turns off, as without the chain.
		if err := systemChain.bootNext("/sys/class/block", parts["esp"]); err != nil {
			say("no boot entry for the next start, the computer turns off: %v", err)
		} else {
			w.update(func(s *installv1.State) { s.Restart = true })
		}
	}
	return nil
}

// hasFlag tells whether the command line has word as a whole argument.
func hasFlag(cmdline, word string) bool {
	for _, f := range strings.Fields(cmdline) {
		if f == word {
			return true
		}
	}
	return false
}

// diskOf is the disk holding a block device, itself for a whole disk.
func diskOf(dev string) (string, error) {
	p, err := filepath.EvalSymlinks(filepath.Join("/sys/class/block", dev))
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(p, "partition")); err == nil {
		return filepath.Base(filepath.Dir(p)), nil
	}
	return dev, nil
}

// candidates lists eligible disks in name order and records the kernel
// disk sequence number before the window offers any of them.
func candidates(sysBlock, isoDisk string) (found []string, sequences map[string]int64, err error) {
	var small []string
	sequences = make(map[string]int64)
	entries, err := os.ReadDir(sysBlock)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if name == isoDisk || skipped(name) {
			continue
		}
		dir := filepath.Join(sysBlock, name)
		seq := readInt(filepath.Join(dir, "diskseq"))
		if key, known := keyStatus(dir); !known || key || seq <= 0 {
			continue
		}
		if readInt(filepath.Join(dir, "ro")) != 0 {
			continue
		}
		if readInt(filepath.Join(dir, "size"))*512 < minDisk() {
			small = append(small, name)
			continue
		}
		sequences[name] = seq
		found = append(found, name)
	}
	switch {
	case len(found) > 0:
		return found, sequences, nil
	case len(small) > 0:
		return nil, nil, fmt.Errorf("%w of at least %d GiB (too small: %s)", errNoDisk, minDisk()>>30, strings.Join(small, ", "))
	}
	return nil, nil, errNoDisk
}

var (
	errNoDisk       = errors.New("no disk")
	errSeveralDisks = errors.New("several disks")
	errNotEmpty     = errors.New("disk is not empty")
)

// Without a person to choose, require a single eligible disk before
// checking its contents. Never choose between disks by looking for an empty one.
func automaticDisk(ctx context.Context, found []string, empty func(context.Context, string) error) (string, error) {
	if len(found) == 0 {
		return "", automaticDiskStop(errNoDisk)
	}
	if len(found) > 1 {
		return "", automaticDiskStop(fmt.Errorf("%w (%s)", errSeveralDisks, strings.Join(found, ", ")))
	}
	if err := empty(ctx, found[0]); err != nil {
		return "", automaticDiskStop(err)
	}
	return found[0], nil
}

func automaticDiskStop(err error) error {
	const disk = installv1.StopKind_STOP_KIND_DISK
	switch {
	case errors.Is(err, errNotEmpty):
		return stopped(disk, "Le disque n’est pas vide",
			"L’installation automatique nécessite un disque vide. Rien n’a été effacé. Contactez votre organisation.", err)
	case errors.Is(err, errSeveralDisks):
		return stopped(disk, "Plusieurs disques disponibles", diskWords(err), err)
	case errors.Is(err, errNoDisk):
		return stopped(disk, "Pas de disque où installer", diskWords(err), err)
	default:
		return stopped(disk, "Impossible de vérifier que le disque est vide",
			"Rien n’a été effacé. Faites vérifier le disque avant de recommencer.", err)
	}
}

// A name can be reused while the person chooses or the archive is
// checked. Only the kernel identifies the original disk, never the UI.
func sameTarget(sysBlock, isoDisk, name string, sequence int64, automatic bool) bool {
	_, current, err := candidates(sysBlock, isoDisk)
	return err == nil && (!automatic || len(current) == 1) && sequence > 0 && current[name] == sequence &&
		readInt(filepath.Join(sysBlock, name, "diskseq")) == sequence
}

func skipped(name string) bool {
	for _, p := range []string{"loop", "ram", "zram", "sr", "dm-", "md", "nbd", "fd"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func readInt(path string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return -1
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return -1
	}
	return n
}

// checkEmpty refuses a disk with partitions or any signature blkid knows:
// erasing a disk that holds something asks the person first.
func checkEmpty(ctx context.Context, disk string) error {
	entries, err := os.ReadDir(filepath.Join("/sys/block", disk))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), disk) {
			return fmt.Errorf("%w: /dev/%s has partitions", errNotEmpty, disk)
		}
	}
	return checkSignatures(ctx, "/dev/"+disk)
}

// blkid -p exits with 2 both when no signature is found and when the
// device cannot be opened, sometimes without a diagnostic. Require a
// successful, empty, read-only listing as well. Never parse disk labels.
func checkSignatures(ctx context.Context, path string) error {
	var out, diagnostic bytes.Buffer
	probe := exec.CommandContext(ctx, "blkid", "-p", "-o", "export", path)
	probe.Stdout, probe.Stderr = &limited{&out, 0}, &limited{&diagnostic, 0}
	err := probe.Run()
	var exit *exec.ExitError
	if err == nil {
		return fmt.Errorf("%w: signature on %s", errNotEmpty, path)
	}
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || out.Len() != 0 || diagnostic.Len() != 0 {
		return fmt.Errorf("blkid %s: %w", path, err)
	}

	list := exec.CommandContext(ctx, "wipefs", "--no-act", "--noheadings", "--output", "TYPE", path)
	list.Stdout, list.Stderr = &limited{&out, 0}, &limited{&diagnostic, 0}
	if err := list.Run(); err != nil {
		return fmt.Errorf("listing signatures on %s: %w", path, err)
	}
	if diagnostic.Len() != 0 {
		return fmt.Errorf("warning while listing signatures on %s", path)
	}
	if out.Len() != 0 {
		return fmt.Errorf("%w: signature on %s", errNotEmpty, path)
	}
	return nil
}

// Recheck the disk after verifying the installation media. Its name
// may have been reused since the choice was made.
func beforeWrite(ctx context.Context, m installmedia.Manifest, isoRepo, sysBlock, isoDisk, target string, sequence int64, automatic bool, export *exportSource, sources *catalogSources, checkTPM func() error) error {
	if err := verifyRepository(ctx, m, isoRepo); err != nil {
		return stopped(installv1.StopKind_STOP_KIND_KEY, "La clé d’installation est abîmée",
			"Une partie du système qu’elle porte ne se vérifie pas. Refaites la clé d’installation, puis recommencez.", err)
	}
	if err := sources.present(); err != nil {
		return catalogStop(err)
	}
	if err := checkRoom(readInt(filepath.Join(sysBlock, target, "size"))*512-(minDisk()-minDataSize), export.size(), sources.size()); err != nil {
		return err
	}
	if err := checkTPM(); err != nil {
		return err
	}
	if !sameTarget(sysBlock, isoDisk, target, sequence, automatic) {
		return stopped(installv1.StopKind_STOP_KIND_DISK, "Les disques disponibles ont changé",
			"Vérifiez les disques branchés, puis recommencez.", fmt.Errorf("installation target /dev/%s no longer eligible", target))
	}
	return nil
}

const installFree = 2 << 30

// checkRoom tells whether a data partition of data bytes holds what the
// installation copies there: the export folder of the organization, then
// the catalogues. Part of it goes to its own structures: those of ext4,
// LUKS and, asked, the tags of the authenticated disk. installFree stays
// free after them, as for any operation (ARCHITECTURE.md 11.2.3): under it,
// the first islet opened would be paused.
func checkRoom(data, export, catalogs int64) error {
	free := data - data/32 - 256<<20 - installFree
	if export > 0 && export > free {
		return exportStop(false, fmt.Errorf("the export folder requires %d bytes: %w", export, syscall.ENOSPC))
	}
	if catalogs > 0 && catalogs > free-export {
		return stopped(installv1.StopKind_STOP_KIND_DISK, "Il manque de la place", "Les îlots de la clé USB ne tiennent pas sur le disque choisi. Préparez une clé avec moins d’îlots ou choisissez un disque plus grand.", fmt.Errorf("catalogue parts require %d bytes", catalogs))
	}
	return nil
}

// verifyRepository checks the source before the target disk is written.
func verifyRepository(ctx context.Context, m installmedia.Manifest, repo string) error {
	cmd := exec.CommandContext(ctx, "ostree", "rev-parse", "--repo="+repo, m.Ref)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("reading the installation ref: %w", err)
	}
	if strings.TrimSpace(string(out)) != m.Commit {
		return errors.New("installation ref does not match the manifest")
	}
	if _, err := os.Lstat(filepath.Join(repo, "state", m.Commit+".commitpartial")); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return errors.New("incomplete installation commit")
	}
	return runCmd(ctx, "ostree", "fsck", "--repo="+repo)
}

// deploy puts the commit of the manifest in the root partition, pulled from
// the ISO's repository with every object checked, then enables fs-verity
// on its files, without which the initramfs refuses the signed tree.
// It returns the directory of the deployment.
func deploy(ctx context.Context, m installmedia.Manifest, isoRepo, root string, verifying func()) (string, error) {
	repo := filepath.Join(root, "ostree/repo")
	steps := [][]string{
		{"ostree", "admin", "init-fs", "--modern", root},
		{"ostree", "admin", "os-init", "--sysroot=" + root, m.OS},
		{"ostree", "config", "--repo=" + repo, "set", "sysroot.bootloader", "none"},
		{"ostree", "config", "--repo=" + repo, "set", "ex-integrity.composefs", "true"},
		{"ostree", "pull-local", "--untrusted", "--repo=" + repo, isoRepo, m.Commit},
	}
	for _, s := range steps {
		if err := runCmd(ctx, s[0], s[1:]...); err != nil {
			return "", err
		}
	}
	say("deploying")
	// By commit, as updates do: a ref would keep this tree once replaced.
	if err := runCmd(ctx, "ostree", "admin", "deploy", "--sysroot="+root, "--os="+m.OS, "--retain", m.Commit); err != nil {
		return "", err
	}
	deployment := fmt.Sprintf("deploy/%s/deploy/%s.0", m.OS, m.Commit)
	if _, err := os.Stat(filepath.Join(root, "ostree", deployment)); err != nil {
		return "", err
	}
	if err := os.Symlink(deployment, filepath.Join(root, "ostree/root.a")); err != nil {
		return "", err
	}
	verifying()
	say("enabling fs-verity")
	if err := runCmd(ctx, "ostree", "admin", "post-copy", "--sysroot="+root); err != nil {
		return "", err
	}
	return filepath.Join(root, "ostree", deployment), nil
}

func checkSHA256(path, want string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s: SHA-256 %s, expected %s", path, got, want)
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func writeFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func mount(ctx context.Context, dev, dir, fstype, opts string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	args := []string{"-t", fstype}
	if opts != "" {
		args = append(args, "-o", opts)
	}
	return runCmd(ctx, "mount", append(args, dev, dir)...)
}

func unmount(dir string) {
	for i := 0; i < 5; i++ {
		if err := syscall.Unmount(dir, 0); err == nil || errors.Is(err, syscall.EINVAL) {
			return
		}
		time.Sleep(time.Second)
	}
}

func runCmd(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}
