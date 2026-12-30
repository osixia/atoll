package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/osixia/atoll/agent/internal/bootchain"
	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
)

// The repair by the installation key (ARCHITECTURE.md 6.0.1,
// « Récupération »): root and data have no code, the TPM alone opens
// root, and data opens by its key kept in root, so follows it. When the
// TPM no longer opens root because the firmware lost the product's
// keys, or Secure Boot was turned off, the installation key, started in
// that state, finds the Osixia Atoll installed and tells whether PCR 7
// can come back: the same TPM, and the same keys and dbx as when root was
// bound to it (the token osixia-atoll-agent keeps in root, bootchain), db
// being any of the lists the product has had, each in the installation key.
// Then it enrolls the product's keys, public, without any secret, or says
// to turn Secure Boot on again. Of the disk, it reads the LUKS2 header of
// a partition named as root alone, never opened nor mounted.

type repairKind int

const (
	noRepair repairKind = iota
	// repairEnroll: the firmware in Setup mode, the keys to enroll again.
	repairEnroll
	// repairSecureBoot: the product's keys in place, Secure Boot off.
	repairSecureBoot
)

// errPowerOff: the person turned the computer off from the repair.
var errPowerOff = errors.New("turned off from the repair")

// repairOf decides from what root's header says, the product's keys, with
// every write of db it has had, the firmware's and the TPM's storage root
// key; it gives the file of the db to enroll, that root was bound to, and
// otherwise why not.
func repairOf(h bootchain.Header, product bootchain.Keys, writes []bootchain.DBWrite, firmware bootchain.Keys, srk []byte, setupMode, secureBoot bool) (kind repairKind, db, why string) {
	switch {
	case !h.Sealed || h.Chain == nil:
		return noRepair, "", "never bound to Secure Boot"
	case !h.SameTPM(srk):
		return noRepair, "", "another TPM, or cleared"
	}
	// What opens root: the keys of the last start, and those a lock was
	// bound to beforehand.
	bound := []bootchain.Keys{*h.Chain}
	for _, n := range h.Next {
		keys := *h.Chain
		keys.DB, keys.DBX = n.DB, n.DBX
		bound = append(bound, keys)
	}
	bound = slices.DeleteFunc(bound, func(k bootchain.Keys) bool { return k.DBX != firmware.DBX })
	switch {
	case len(bound) == 0:
		return noRepair, "", "dbx changed"
	case setupMode:
		for _, k := range bound {
			for _, w := range writes {
				if k.PK == product.PK && k.KEK == product.KEK && k.DB == bootchain.Digest(w.List) {
					return repairEnroll, w.File, ""
				}
			}
		}
		return noRepair, "", "other product keys"
	case !secureBoot && slices.ContainsFunc(bound, firmware.SameKeys):
		return repairSecureBoot, "", ""
	}
	return noRepair, "", "other Secure Boot keys"
}

// errSeveralRoots: more than one partition named as root, none taken.
var errSeveralRoots = errors.New("several partitions named as root")

// installedRoot is the partition of root of an Osixia Atoll on a disk of
// this computer, by its name in the GPT: the installation key, and any USB
// key or disk that cannot be told one (keyStatus), aside, as for the choice
// of the disk; none: "". Several are refused rather than one chosen.
func installedRoot(sysBlock, isoDisk string) (string, error) {
	entries, _ := os.ReadDir(sysBlock)
	var found []string
	for _, e := range entries {
		disk := e.Name()
		if disk == isoDisk || skipped(disk) {
			continue
		}
		if key, known := keyStatus(filepath.Join(sysBlock, disk)); !known || key {
			continue
		}
		for _, part := range volumes(sysBlock, disk) {
			uevent, err := readBounded(filepath.Join(sysBlock, disk, part, "uevent"), 4<<10)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(uevent), "\n") {
				if line == "PARTNAME="+rootLabel {
					found = append(found, "/dev/"+part)
				}
			}
		}
	}
	switch len(found) {
	case 0:
		return "", nil
	case 1:
		return found[0], nil
	}
	return "", fmt.Errorf("%w: %s", errSeveralRoots, strings.Join(found, ", "))
}

// findRepair looks for an Osixia Atoll to repair here: its root, what can
// be done and the db to enroll.
func (c chainPaths) findRepair(ctx context.Context, sysBlock, isoDisk string) (node string, kind repairKind, db, why string) {
	node, err := installedRoot(sysBlock, isoDisk)
	if err != nil {
		say("no repair: %v", err)
		return "", noRepair, "", ""
	}
	if node == "" {
		return "", noRepair, "", ""
	}
	meta, err := outputBounded(ctx, bootchain.MaxHeader, "cryptsetup", "luksDump", "--dump-json-metadata", node)
	if err != nil {
		return node, noRepair, "", err.Error()
	}
	h, err := bootchain.ParseHeader(meta)
	if err != nil {
		return node, noRepair, "", err.Error()
	}
	firmware, err := bootchain.Read(c.efivars)
	if err != nil {
		return node, noRepair, "", err.Error()
	}
	product, err := bootchain.Product(c.enroll, firmware.DBX)
	if err != nil {
		return node, noRepair, "", err.Error()
	}
	writes, err := bootchain.DBWrites(c.enroll)
	if err != nil {
		return node, noRepair, "", err.Error()
	}
	srk, _ := outputBounded(ctx, 4<<10, "systemd-analyze", "srk")
	setup, _ := bootchain.Var(c.efivars, "SetupMode", bootchain.EFIGlobal)
	secure, _ := bootchain.Var(c.efivars, "SecureBoot", bootchain.EFIGlobal)
	kind, db, why = repairOf(h, product, writes, firmware, srk, bytes.Equal(setup, []byte{1}), bytes.Equal(secure, []byte{1}))
	return node, kind, db, why
}

// offerRepair repairs the Osixia Atoll found here, when it can be, and
// tells whether it did: with an organization file, without a question;
// without, when the person chooses it, who can install anew instead.
func offerRepair(ctx context.Context, w *window, isoDisk string, withOrganization bool) (bool, error) {
	node, kind, db, why := systemChain.findRepair(ctx, "/sys/block", isoDisk)
	if node == "" {
		return false, nil
	}
	if kind == noRepair {
		say("Osixia Atoll on %s: no repair (%s)", node, why)
		return false, nil
	}
	say("Osixia Atoll on %s: can be repaired", node)
	if withOrganization {
		if kind == repairSecureBoot {
			return false, stopped(installv1.StopKind_STOP_KIND_PROTECTION, "Secure Boot a été coupé",
				"Osixia Atoll est déjà sur cet ordinateur. Rallumez Secure Boot dans les réglages de démarrage de l’ordinateur, puis redémarrez sans la clé d’installation : il s’ouvrira de nouveau, sans rien effacer.", nil)
		}
		return true, repair(w, db)
	}
	w.update(func(s *installv1.State) {
		s.Phase, s.SecureBootOff = installv1.Phase_PHASE_REPAIR, kind == repairSecureBoot
	})
	say("waiting for the choice of the window: repair or install anew")
	select {
	case again := <-w.repairs:
		if !again {
			return false, nil
		}
	case <-w.off:
		return false, errPowerOff
	case <-ctx.Done():
		return false, ctx.Err()
	}
	return true, repair(w, db)
}

// repair enrolls the product's keys again, db from the file db: the next start, under Secure
// Boot, has PCR 7 as when root was bound to it.
func repair(w *window, db string) error {
	w.update(func(s *installv1.State) { s.Phase, s.Percent = installv1.Phase_PHASE_INSTALLING, 50 })
	if err := systemChain.enrollKeys(db); err != nil {
		return stopped(installv1.StopKind_STOP_KIND_PROTECTION, "La réparation n’a pas pu se faire",
			"Le réglage de démarrage de cet ordinateur n’a pas accepté les clés d’Osixia Atoll. Éteignez l’ordinateur, puis recommencez.", err)
	}
	say("Secure Boot keys enrolled again: repaired")
	w.update(func(s *installv1.State) { s.Repaired = true })
	return nil
}

// outputBounded runs a command and gives its output, at most max bytes.
func outputBounded(ctx context.Context, max int, name string, args ...string) ([]byte, error) {
	var out, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &limited{&out, max}, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %s", name, err, bytes.TrimSpace(stderr.Bytes()))
	}
	if out.Len() > max {
		return nil, fmt.Errorf("%s: output too large", name)
	}
	return out.Bytes(), nil
}

// limited keeps at most n bytes and one more, to tell it was more.
type limited struct {
	b *bytes.Buffer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.n + 1 - l.b.Len(); room > 0 {
		l.b.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}
