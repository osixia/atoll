package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"golang.org/x/sys/unix"
)

// A new organization file for a computer that keeps one and is no longer
// new (ARCHITECTURE.md 6.0, « Autorités »): taken without a new
// enrollment, signed only by a key that a CA the computer knows already
// certifies, valid now, and not older than the file kept. With an MDM, it
// comes with its documents (receiveMDM, policystore.Store.ReceiveMDM);
// without, by an import in Administration, in the administrator mode
// (ACTION_IMPORT_ORGANIZATION_FILE, reserved): the file and the export
// folder it designates, beside it on the key, take the place of those
// kept, and its configuration of the organization applies as an import by
// the administrator (name, logo, help desk, background…); neither the
// configuration of the computer nor the people, the computer being in use.

// receiveMDM is the way of what a synchronisation with the MDM brings, its
// organization file with its documents: the file the computer kept from
// its enrollment, in organizationDir, the date no file comes older than
// while the store keeps none. The MDM client calls it.
func receiveMDM(store *policystore.Store, organizationDir string, r policystore.MDMReceived) (bool, error) {
	if r.File != nil && r.Kept == nil && store.MDMFile() == nil {
		kept, err := readKept(filepath.Join(organizationDir, orgfile.Name))
		switch {
		case err == nil:
			r.Kept = kept
		case !errors.Is(err, fs.ErrNotExist):
			return false, err
		}
	}
	changed, change, err := store.ReceiveMDM(r)
	if err != nil {
		return changed, err
	}
	if change.Authorities {
		log.Print("organization file from the MDM: the CAs of the organization changed; documents kept under a CA no longer named stay until replaced")
	}
	// The MDM client follows the file kept with the documents
	// (policystore.Store.MDMFile): the next synchronisation goes to the
	// new address, its TLS authority that of the new file.
	if change.Origin {
		log.Print("organization file from the MDM: the address of the MDM changed")
	}
	return changed, nil
}

// updatePendingName records, by its fingerprint, a file taken in place of
// the kept one whose configuration of the organization is not applied yet:
// written before the file is replaced, removed once applied; a cut in
// between is ended at the next start (applyOrganizationUpdate).
const updatePendingName = "update-pending"

var (
	// errFileFromMDM refuses the import of a file on a computer an MDM
	// manages: its file comes with its documents.
	errFileFromMDM = errors.New("Le fichier d’organisation de cet ordinateur vient de son MDM.")
	// errFileInvalid refuses a file that does not read, or whose key is
	// expired or revoked.
	errFileInvalid = errors.New("Ce fichier d’organisation n’est pas valide. Demandez-en un autre à votre organisation.")
	// errFileNamesMDM refuses, on a computer without an MDM, a file that
	// names one: enrolling takes a new installation.
	errFileNamesMDM = errors.New("Ce fichier d’organisation nomme un MDM : il faut réinstaller Atoll pour en dépendre.")
	// errKeptInvalid: the kept file no longer reads.
	errKeptInvalid = errors.New("Le fichier d’organisation conservé sur cet ordinateur n’est plus valide. Il ne peut pas être remplacé ici.")
)

// Words of what an import changed (organizationChanges).
const (
	changedFile        = "Le fichier d’organisation de cet ordinateur est remplacé."
	changedSame        = "Ce fichier est déjà celui de cet ordinateur."
	changedAuthorities = "Les clés de signature de votre organisation ont changé."
	changedName        = "Le nom de l’organisation a changé."
	changedLogo        = "Le logo a changé."
	changedSupport     = "L’assistance a changé."
	changedBackground  = "L’image de fond a changé."
	changedOther       = "D’autres réglages de l’organisation ont changé."
)

// importOrganizationFile takes raw, an organization file read on key at at,
// in place of the kept one in dir, in the administrator mode, which the
// caller checked (reserved): on a computer without an MDM that keeps one.
// A new computer takes it as at the welcome screen (useOrganizationFile).
// It gives what changed, in the words of the person.
func importOrganizationFile(ctx context.Context, dir string, raw []byte, key keyFiles, at *agentv1.UsbFile, t *policyTransfer, newComputer bool, now time.Time) ([]string, error) {
	if t.store.Managed() {
		return nil, errFileFromMDM
	}
	file, err := orgfile.Accept(raw, now)
	if err != nil {
		return nil, errFileInvalid
	}
	if err := t.fileAllowed(file); err != nil {
		return nil, err
	}
	keptRaw, err := readKept(filepath.Join(dir, orgfile.Name))
	if errors.Is(err, fs.ErrNotExist) && !newComputer {
		// No CA known: no file comes from its organization.
		return nil, orgfile.ErrOtherOrganization
	}
	var former *orgfile.File
	if err == nil {
		if former, err = orgfile.Read(keptRaw, time.Time{}); err != nil {
			return nil, errKeptInvalid
		}
		if bytes.Equal(keptRaw, raw) {
			return []string{changedSame}, nil
		}
		if err := file.Follows(former.Authorities, former.SignedUnix, orgca.At{Now: now}); err != nil {
			if errors.Is(err, orgfile.ErrOtherOrganization) || errors.Is(err, orgfile.ErrOlder) {
				return nil, err
			}
			return nil, errFileInvalid
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	before := t.store.Organization()
	if newComputer {
		if err := useOrganizationFile(ctx, dir, raw, key, at, t, true, now); err != nil {
			return nil, err
		}
	} else {
		if file.Mdm != nil {
			return nil, errFileNamesMDM
		}
		if err := replaceOrganizationFile(ctx, dir, raw, file, key, at, t); err != nil {
			return nil, err
		}
	}
	return organizationChanges(former, file, before, t.store.Organization()), nil
}

// replaceOrganizationFile puts file, raw, in place of the kept one on a
// computer no longer new: the export folder it designates first, kept
// already or brought from beside it on the key (bringExport), then the
// record of the update, the file, and its configuration of the
// organization (applyOrganizationUpdate). Each step holds a cut: an export
// replaced alone serves no one on a computer no longer new, and the record
// ends the rest at the next start.
func replaceOrganizationFile(ctx context.Context, dir string, raw []byte, file *orgfile.File, key keyFiles, at *agentv1.UsbFile, t *policyTransfer) error {
	if len(file.ExportManifest) != 0 {
		if err := t.bringExport(ctx, dir, key, at, file.ExportManifest); err != nil {
			log.Printf("organization file imported: %v", err)
			if room := roomError(err); room != nil {
				return room
			}
			if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) {
				return errors.New("Il manque de la place sur cet ordinateur pour les réglages de ce fichier d’organisation.")
			}
			return errNoExport
		}
	}
	fingerprint := hex.EncodeToString(file.Fingerprint[:]) + "\n"
	if err := writeAtomic(filepath.Join(dir, updatePendingName), []byte(fingerprint)); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, orgfile.Name), raw); err != nil {
		return err
	}
	if _, err := applyOrganizationUpdate(ctx, dir, t); err != nil {
		return err
	}
	return nil
}

// applyOrganizationUpdate applies, on a computer no longer new, the
// configuration of the organization of the export the kept file designates,
// when the record of an update names it, then removes the record; one that
// names another file, the cut having come before the file was replaced, is
// removed. It reports whether it applied one.
func applyOrganizationUpdate(ctx context.Context, dir string, t *policyTransfer) (bool, error) {
	record := filepath.Join(dir, updatePendingName)
	pending, err := readSmall(record, 128)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	raw, err := readKept(filepath.Join(dir, orgfile.Name))
	if err != nil {
		return false, err
	}
	file, err := orgfile.Read(raw, time.Time{})
	if err != nil {
		return false, err
	}
	fingerprint := hex.EncodeToString(file.Fingerprint[:]) + "\n"
	if string(pending) != fingerprint {
		return false, removeSynced(record)
	}
	if len(file.ExportManifest) != 0 && file.Mdm == nil {
		if err := t.applyExportOrganization(ctx, dir, file.ExportManifest); err != nil {
			return false, err
		}
	}
	if err := writeAtomic(filepath.Join(dir, appliedName), []byte(fingerprint)); err != nil {
		return false, err
	}
	return true, removeSynced(record)
}

// applyExportOrganization applies the configuration of the organization of
// the kept export, of print manifest, in place of the one in force, as an
// import by the administrator, alone; the same again changes nothing.
func (t *policyTransfer) applyExportOrganization(ctx context.Context, dir string, manifest []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	export, err := t.readKeptExport(ctx, filepath.Join(dir, installmedia.OrganizationExportDir), manifest)
	if err != nil {
		return err
	}
	defer t.closeKeptExport(export)
	if !export.read.Organization {
		return nil
	}
	// An import does not replace the organization of a computer that has
	// one: the former taken back first, as for a file that replaces
	// another on a new computer (applyKeptOrganization), the keys it
	// revoked kept. A cut in between leaves the record, which ends it.
	if _, err := t.store.ImportOrganization(policy.Organization{}); err != nil {
		return err
	}
	s := &agentv1.TransferSelection{Purpose: export.read.Purpose, BaseState: export.read.BaseState, Organization: true, Apply: true, OperationId: export.read.OperationId}
	_, _, _, _, err = t.importFromKey(ctx, &agentv1.Request{UsbFile: export.file(), Transfer: s}, export.files)
	return err
}

func removeSynced(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncTransferDirectory(filepath.Dir(path))
}

// organizationChanges says what taking file in place of former, nil
// without, changed, the configuration of the organization before and
// after.
func organizationChanges(former, file *orgfile.File, before, after policy.Organization) []string {
	out := []string{changedFile}
	if former != nil && !slices.EqualFunc(former.Authorities, file.Authorities, bytes.Equal) {
		out = append(out, changedAuthorities)
	}
	if before.Name != after.Name {
		out = append(out, changedName)
	}
	if before.Logo != after.Logo {
		out = append(out, changedLogo)
	}
	if !reflect.DeepEqual(before.Support, after.Support) {
		out = append(out, changedSupport)
	}
	if before.Background != after.Background {
		out = append(out, changedBackground)
	}
	before.Name, before.Logo, before.Support, before.Background = after.Name, after.Logo, after.Support, after.Background
	if !reflect.DeepEqual(before, after) {
		out = append(out, changedOther)
	}
	return out
}
