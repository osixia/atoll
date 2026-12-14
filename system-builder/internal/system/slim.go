package system

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// keptLocales are the translations the system keeps in /usr/share/locale:
// the interface is French, and what GTK, WebKit and the portal's file
// chooser show around it comes from their own translations; English,
// for a computer set to it. locale.alias is glibc's, not a translation.
var keptLocales = []string{"locale.alias", "fr", "fr_*", "en", "en_*"}

// slimSteps keep the deltas of the tree small (ARCHITECTURE.md 13.3), run
// in the build tree on the system's tree, before its initramfs is made:
// Debian compresses each module of the kernel, which a delta cannot reuse
// from one kernel to the next, so they are decompressed (their signature,
// appended before the compression, stays) and depmod lists them again;
// documentation, manuals and translations go, but the copyright files,
// that Debian ships with each package, and keptLocales.
func slimSteps(tree, kver string) [][]string {
	modules := filepath.Join(tree, "usr/lib/modules", kver)
	share := filepath.Join(tree, "usr/share")
	doc := filepath.Join(share, "doc")
	locale := []string{"find", filepath.Join(share, "locale"), "-mindepth", "1", "-maxdepth", "1"}
	for _, l := range keptLocales {
		locale = append(locale, "!", "-name", l)
	}
	locale = append(locale, "-exec", "rm", "-rf", "{}", "+")
	return [][]string{
		{"find", modules, "-name", "*.ko.xz", "-exec", "unxz", "-q", "{}", "+"},
		// The configuration of the tree, not the build host's: -b moves
		// the modules only. The first directory overrides a file of the
		// same name in the second, as /etc does /usr/lib on the system.
		{"depmod", "-a", "-b", tree, "-C", filepath.Join(tree, "etc/depmod.d"), "-C", filepath.Join(tree, "usr/lib/depmod.d"), kver},
		// A directory of /usr/share/doc may be a link to another package's
		// of the same source, where its copyright file is: kept.
		{"find", doc, "-mindepth", "1", "!", "-type", "d", "!", "-xtype", "d", "!", "-name", "copyright", "-delete"},
		{"find", doc, "-mindepth", "1", "-type", "d", "-empty", "-delete"},
		{"rm", "-rf", filepath.Join(share, "man"), filepath.Join(share, "info"), filepath.Join(share, "help")},
		locale,
	}
}

// compressedModule tells a module Debian left compressed.
func compressedModule(name string) bool {
	for _, ext := range []string{".ko.xz", ".ko.zst", ".ko.gz"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// checkModules refuses a tree whose kernel still has compressed modules,
// on disk or in modules.dep: Debian changing its compression would
// otherwise only make the deltas big again, unnoticed.
func checkModules(modules string) error {
	n := 0
	err := filepath.WalkDir(modules, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			if compressedModule(d.Name()) {
				return fmt.Errorf("%s: module still compressed", p)
			}
			if strings.HasSuffix(d.Name(), ".ko") {
				n++
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%s: no module", modules)
	}
	f, err := os.Open(filepath.Join(modules, "modules.dep"))
	if err != nil {
		return err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64*1024), 1024*1024)
	for s.Scan() {
		for _, field := range strings.Fields(s.Text()) {
			if compressedModule(strings.TrimSuffix(field, ":")) {
				return fmt.Errorf("modules.dep still names %s", field)
			}
		}
	}
	return s.Err()
}

// initramfsTrim leaves out of the initramfs, of the system and of the
// installation, what never serves to start a computer: dracut's modules
// of other uses (FIDO2 and PKCS#11 tokens, hibernation, virtual machine
// shares, other modules' extras), file systems other than ext4, vfat,
// erofs and overlay, network shares and the network, storage adapters of
// servers and InfiniBand. What starts a computer stays: NVMe, SATA,
// eMMC and SD, USB storage, virtio, dm-crypt and dm-verity, keyboards,
// the TPM. dracut takes each name as the end of a module's: none here
// is the end of a module that starts a computer.
var initramfsTrim = []string{
	"--omit", "fido2 pkcs11 resume virtfs virtiofs nvdimm lunmask kernel-modules-extra",
	"--omit-drivers", strings.Join([]string{
		// File systems.
		"xfs", "btrfs", "ocfs2", "cifs", "smbfs", "ksmbd", "f2fs", "ceph", "gfs2", "kafs", "ubifs", "ntfs3?",
		"nilfs2", "dlm", "jfs", "hfsplus", "hfs", "udf", "minix", "zonefs", "orangefs", "gfs2",
		"nfs.*", "lockd", "sunrpc", "rpcsec.*", "rxrpc", "9p", "fuse", "bcachefs",
		// The network, Bluetooth.
		"bluetooth", "btusb", "btbcm", "btintel", "btrtl", "btmtk", "btqca", "btsdio", "hidp", "cfg80211", "mac80211", "rfkill",
		// Storage adapters of servers, InfiniBand.
		"lpfc", "qla2xxx", "qla4xxx", "bfa", "fnic", "mpt3sas", "aic7xxx", "aic79xx", "megaraid.*",
		"pm80xx", "mpi3mr", "isci", "be2iscsi", "bnx2fc", "bnx2i", "qedf", "qedi", "csiostor",
		"hpsa", "smartpqi", "ib_.*", "rdma_.*", "mlx.*", "iw_.*",
	}, " "),
}
