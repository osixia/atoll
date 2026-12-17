package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode"

	"github.com/osixia/atoll/agent/internal/input"
	"github.com/osixia/atoll/agent/internal/policybundle"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgfile"
)

// offered are the disks the window offers, each told empty or not: by
// blkid alone, never mounted nor read (ARCHITECTURE.md 6.0).
func offered(ctx context.Context, sysBlock, isoDisk string) ([]*installv1.Disk, error) {
	found, _, err := candidates(sysBlock, isoDisk)
	if err != nil {
		return nil, err
	}
	var disks []*installv1.Disk
	for _, name := range found {
		dir := filepath.Join(sysBlock, name)
		empty := checkEmpty(ctx, name) == nil
		disks = append(disks, &installv1.Disk{Id: name, Size: uint64(readInt(filepath.Join(dir, "size"))) * 512,
			Model: diskModel(filepath.Join(dir, "device/model")), Empty: empty})
	}
	return disks, nil
}

// diskModel is the model a disk tells, a label only: printable, bounded.
func diskModel(path string) string {
	b, err := readBounded(path, 256)
	if err != nil {
		return ""
	}
	model := strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, strings.TrimSpace(string(b)))
	if r := []rune(model); len(r) > 64 {
		model = string(r[:64])
	}
	return model
}

// diskWords says why there is no disk where to install.
func diskWords(err error) string {
	switch {
	case errors.Is(err, errSeveralDisks):
		return "Cet ordinateur a plusieurs disques, et votre organisation ne dit pas lequel prendre. Demandez-lui quoi faire."
	case errors.Is(err, errNoDisk) && strings.Contains(err.Error(), "too small"):
		return fmt.Sprintf("Le disque de cet ordinateur est trop petit : il faut au moins %d Go.", minDisk()>>30)
	}
	return "Cet ordinateur n’a pas de disque où installer Osixia Atoll. Les clés USB ne comptent pas."
}

// locales are the languages the window offers, and the locale each gives
// to the installed system.
var locales = map[string]string{
	"fr": "fr_FR.UTF-8", "en": "en_US.UTF-8", "de": "de_DE.UTF-8", "es": "es_ES.UTF-8", "it": "it_IT.UTF-8",
	"nl": "nl_NL.UTF-8", "pt": "pt_PT.UTF-8", "ar": "ar_MA.UTF-8", "ca": "ca_ES.UTF-8", "cs": "cs_CZ.UTF-8",
	"da": "da_DK.UTF-8", "el": "el_GR.UTF-8", "eu": "eu_ES.UTF-8", "fi": "fi_FI.UTF-8", "hu": "hu_HU.UTF-8",
	"ja": "ja_JP.UTF-8", "nb": "nb_NO.UTF-8", "pl": "pl_PL.UTF-8", "ro": "ro_RO.UTF-8", "ru": "ru_RU.UTF-8",
	"sv": "sv_SE.UTF-8", "tr": "tr_TR.UTF-8", "uk": "uk_UA.UTF-8", "zh": "zh_CN.UTF-8",
}

var zonePattern = regexp.MustCompile(`^[A-Z][A-Za-z_+-]{1,30}(/[A-Za-z0-9_+-]{1,30}){1,2}$`)

// zoneinfo is where the time zones of the system are.
var zoneinfo = "/usr/share/zoneinfo"

// validZone checks a time zone against those of the system: a name of
// its own, a file of the zones.
func validZone(zone string) bool {
	if !zonePattern.MatchString(zone) {
		return false
	}
	st, err := os.Lstat(filepath.Join(zoneinfo, zone))
	return err == nil && st.Mode().IsRegular()
}

// checkChoices checks what the window asks against the disks offered.
func checkChoices(c *installv1.Choices, disks []*installv1.Disk) error {
	if c == nil {
		return errors.New("Aucun choix.")
	}
	if _, ok := locales[c.Language]; !ok {
		return errors.New("Langue inconnue.")
	}
	if !validZone(c.TimeZone) {
		return errors.New("Fuseau horaire inconnu.")
	}
	if _, _, ok := input.SplitLayout(c.Keyboard); !ok {
		return errors.New("Disposition du clavier inconnue.")
	}
	for _, d := range disks {
		if d.Id != c.Disk {
			continue
		}
		if !d.Empty && !c.Erase {
			return errors.New("Ce disque n’est pas vide : confirmez qu’il faut l’effacer.")
		}
		return nil
	}
	return errors.New("Disque inconnu.")
}

// eraseDisk erases a disk the person confirmed: the signatures of its
// partitions, then its partition table, never anything else read; a disk
// or a partition in use (mounted, held by another device) stops first.
func eraseDisk(ctx context.Context, sysBlock, disk string) error {
	if !regexp.MustCompile(`^[a-z][a-z0-9]{1,31}$`).MatchString(disk) {
		return fmt.Errorf("disk %q", disk)
	}
	entries, err := os.ReadDir(filepath.Join(sysBlock, disk))
	if err != nil {
		return err
	}
	devices := []string{}
	for _, e := range entries {
		if partitionOf(disk, e.Name()) {
			devices = append(devices, e.Name())
		}
	}
	mounted, err := mountedDevices()
	if err != nil {
		return err
	}
	for _, d := range append([]string{disk}, devices...) {
		holders := filepath.Join(sysBlock, disk, d, "holders")
		if d == disk {
			holders = filepath.Join(sysBlock, disk, "holders")
		}
		held, err := os.ReadDir(holders)
		if err != nil {
			return fmt.Errorf("checking users of /dev/%s: %w", d, err)
		}
		if len(held) > 0 || mounted["/dev/"+d] {
			return stopped(installv1.StopKind_STOP_KIND_DISK, "Ce disque est utilisé",
				"Il ne peut pas être effacé maintenant. Éteignez l’ordinateur, puis recommencez.", fmt.Errorf("/dev/%s is in use", d))
		}
	}
	// Ask the kernel as well, before wiping even the first partition.
	// A swap partition, for example, does not appear in /proc/self/mounts.
	probe, err := os.OpenFile("/dev/"+disk, os.O_RDONLY|syscall.O_EXCL, 0)
	if errors.Is(err, syscall.EBUSY) {
		return stopped(installv1.StopKind_STOP_KIND_DISK, "Ce disque est utilisé",
			"Il ne peut pas être effacé maintenant. Éteignez l’ordinateur, puis recommencez.", err)
	}
	if err != nil {
		return err
	}
	if err := probe.Close(); err != nil {
		return err
	}
	say("erasing /dev/%s", disk)
	for _, d := range devices {
		if err := runCmd(ctx, "wipefs", "--all", "--force", "--quiet", "/dev/"+d); err != nil {
			return written(err)
		}
	}
	if err := runCmd(ctx, "wipefs", "--all", "--force", "--quiet", "/dev/"+disk); err != nil {
		return written(err)
	}
	if err := runCmd(ctx, "blockdev", "--rereadpt", "/dev/"+disk); err != nil {
		return written(err)
	}
	if err := runCmd(ctx, "udevadm", "settle", "--timeout=30"); err != nil {
		return written(err)
	}
	return nil
}

// mountedDevices are the devices mounted, by their path.
func mountedDevices() (map[string]bool, error) {
	f, err := os.Open("/proc/self/mounts")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	mounted := map[string]bool{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		if source, _, ok := strings.Cut(s.Text(), " "); ok && strings.HasPrefix(source, "/dev/") {
			if real, err := filepath.EvalSymlinks(source); err == nil {
				source = real
			}
			mounted[source] = true
		}
	}
	return mounted, s.Err()
}

// written marks a failure once the disk was written.
func written(err error) error {
	var s *stopError
	if errors.As(err, &s) {
		s.Written = true
		return s
	}
	return &stopError{Title: "L’installation n’a pas pu se finir",
		Text: "Le disque choisi est resté inutilisable. Éteignez l’ordinateur, puis recommencez l’installation.", Written: true, err: err}
}

// localeIn is the locale of a language when the tree has it, otherwise
// C.UTF-8: an absent locale would make glibc fall back to ASCII. The
// interface of Atoll does not depend on it.
func localeIn(tree, language string) string {
	name := locales[language]
	compiled := strings.Replace(name, ".UTF-8", ".utf8", 1)
	for _, p := range []string{"usr/lib/locale/" + compiled, "usr/lib/locale/locale-archive"} {
		if _, err := os.Stat(filepath.Join(tree, p)); err == nil && name != "" {
			return name
		}
	}
	say("locale %s not in the system: C.UTF-8", name)
	return "C.UTF-8"
}

// applyChoices gives the installed system the language, the time zone
// and the keyboard chosen: in the /etc of the deployment, and the
// keyboard of the computer in the state of osixia-atoll-agent, on data,
// as it keeps it (ACTION_SET_INPUT).
func applyChoices(etc, data string, c *installv1.Choices) error {
	l, v, _ := input.SplitLayout(c.Keyboard)
	if err := writeFile(filepath.Join(etc, "locale.conf"), []byte("LANG="+localeIn(filepath.Dir(etc), c.Language)+"\n")); err != nil {
		return err
	}
	keyboard := fmt.Sprintf("XKBMODEL=\"pc105\"\nXKBLAYOUT=%q\nXKBVARIANT=%q\nXKBOPTIONS=\"\"\nBACKSPACE=\"guess\"\n", l, v)
	if err := writeFile(filepath.Join(etc, "default/keyboard"), []byte(keyboard)); err != nil {
		return err
	}
	localtime := filepath.Join(etc, "localtime")
	if err := os.Remove(localtime); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Symlink("../usr/share/zoneinfo/"+c.TimeZone, localtime); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(etc, "timezone"), []byte(c.TimeZone+"\n")); err != nil {
		return err
	}
	store := input.Open(filepath.Join(data, "agent/input.json"))
	_, _, err := store.Set(&agentv1.InputSettings{Keyboard: &agentv1.KeyboardSettings{Layout: c.Keyboard, Repeat: true, Delay: 600, Rate: 25}})
	return err
}

// organizationShown is what the window shows of the organization: its
// name and logo, from the export the file designates, sealed with it in
// sealedDir, read only when its manifest has the print the file's
// signature covers (orgfile), and strictly (policybundle).
func organizationShown(org *candidate, sealedDir string) *installv1.Organization {
	if len(org.ExportManifest) == 0 || sealedDir == "" {
		return &installv1.Organization{}
	}
	data, err := readBounded(filepath.Join(sealedDir, installmedia.OrganizationExportDir, orgfile.ExportManifest), orgfile.MaxExportManifest)
	if print := sha256.Sum256(data); err != nil || !bytes.Equal(print[:], org.ExportManifest) {
		return &installv1.Organization{}
	}
	b, err := policybundle.Open(data, "")
	if err != nil || b.Archive.Organization == nil || b.Archive.Organization.Name == "" {
		return &installv1.Organization{}
	}
	return &installv1.Organization{Name: b.Archive.Organization.Name, Logo: b.Archive.Organization.Logo}
}
