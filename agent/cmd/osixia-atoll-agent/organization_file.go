package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strictjson"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

// The organization file the installation kept in data
// (installmedia.OrganizationDataDir), or one brought on a key at the welcome
// screen of a new computer, with the export folder it designates beside it,
// without an MDM: on a new computer, osixia-atoll-agent applies the export
// it designates, kept beside it (installmedia.OrganizationExportDir), as an
// import by the administrator, without any question (ARCHITECTURE.md 6.0,
// « Premier démarrage et inscription »): what it imposes is the
// administrator's choice. Both are checked again, as anything read from
// data: the file by its signature and the chain of its certificate up to a
// CA it names (orgfile.Read), the export by the print of its manifest,
// which the signature covers.

// keptOrganizationDir is the folder of the kept file, in the agent's.
func keptOrganizationDir(agentDir string) string {
	return filepath.Join(agentDir, filepath.Base(installmedia.OrganizationDataDir))
}

// appliedName records the file whose export is applied, by its
// fingerprint: applied once, not again at each start over what came after.
const appliedName = "applied"

// errOtherExport refuses an export folder the file does not designate.
var errOtherExport = errors.New("Le dossier d’export de cet ordinateur n’est pas celui que désigne son fichier d’organisation.")

// applyKeptOrganization applies the export of the kept file on a new
// computer, once per file. It reports whether it applied one. A file that
// replaces one applied first takes back the configurations of the
// organization and of the computer, then sets its own: without an export,
// the defaults. Interrupted, it is done again at the next start, the
// record written last.
func applyKeptOrganization(ctx context.Context, dir string, t *policyTransfer, newComputer bool, now time.Time) (bool, error) {
	cleanStagedExports(dir)
	if t.store.Managed() {
		return false, nil
	}
	// Its administrator code waits for the TPM (tpm_held.go): kept, the
	// file is applied whole at a start after the first one is over.
	if tpmHeld {
		if _, err := os.Lstat(filepath.Join(dir, orgfile.Name)); err == nil {
			return false, errTPMHeld
		}
		return false, nil
	}
	// No longer new: an import in Administration a cut stopped, ended
	// (organization_update.go).
	if !newComputer {
		return applyOrganizationUpdate(ctx, dir, t)
	}
	raw, err := readKept(filepath.Join(dir, orgfile.Name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	file, err := orgfile.Read(raw, now)
	if err != nil {
		return false, err
	}
	if err := t.fileAllowed(file); err != nil {
		return false, err
	}
	// With an MDM, the configurations are its own.
	if file.Mdm != nil {
		return false, nil
	}
	fingerprint := hex.EncodeToString(file.Fingerprint[:])
	before, err := os.ReadFile(filepath.Join(dir, appliedName))
	switch {
	case err == nil && string(before) == fingerprint+"\n":
		return false, nil
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return false, err
	}
	appliedBefore := err == nil
	t.mu.Lock()
	defer t.mu.Unlock()
	// Read and checked first, applied after: an export that does not
	// apply changes nothing.
	var export *keptExport
	if len(file.ExportManifest) != 0 {
		if export, err = t.readKeptExport(ctx, filepath.Join(dir, installmedia.OrganizationExportDir), file.ExportManifest); err != nil {
			return false, err
		}
		defer t.closeKeptExport(export)
	}
	// A file applied before: its configurations taken back, as an import
	// undone, for this one's to take their place; that of the organization
	// replaced at once when the export gives one (applyFileArchive), else
	// taken back last: its files go with it, and nothing could bring it back.
	former := t.store.Computer()
	apply := func() error {
		if appliedBefore {
			if _, err := t.store.ImportComputer(policy.Computer{}); err != nil {
				return fmt.Errorf("configuration of the computer: %w", err)
			}
		}
		if export != nil {
			if err := t.applyKeptExport(ctx, export); err != nil {
				return err
			}
		}
		if appliedBefore && (export == nil || !export.read.Organization) {
			if _, err := t.store.ImportOrganization(policy.Organization{}); err != nil {
				return fmt.Errorf("configuration of the organization: %w", err)
			}
		}
		return nil
	}
	if err := apply(); err != nil {
		// The computer keeps what it had.
		if appliedBefore {
			_, back := t.store.ImportComputer(former)
			err = errors.Join(err, back)
		}
		return false, err
	}
	// Its initial administrator code, if any, on a computer without one;
	// none forgets that of a file before, not used yet.
	if t.admin != nil {
		if err := t.admin.SetInitial(file.AdministratorCode); err != nil {
			return false, fmt.Errorf("initial administrator code: %w", err)
		}
	}
	return true, writeAtomic(filepath.Join(dir, appliedName), []byte(fingerprint+"\n"))
}

// keptExport is the export folder kept with the organization file, read
// as a key by the import (localModel), its manifest read and checked.
type keptExport struct {
	files *localModel
	// read is the import's reading of it, checked, applied as it is.
	read *agentv1.TransferSelection
}

// closeKeptExport forgets the reading of e; t.mu held.
func (t *policyTransfer) closeKeptExport(e *keptExport) {
	delete(t.previews, e.read.OperationId)
	e.files.root.Close()
}

// readKeptExport reads the export folder dir, whose manifest must have the
// print manifest and be without protection; t.mu held. Its application
// checks that the import reads the same manifest again.
func (t *policyTransfer) readKeptExport(ctx context.Context, dir string, manifest []byte) (*keptExport, error) {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errOtherExport
	}
	if err != nil {
		return nil, err
	}
	e := &keptExport{files: &localModel{root: root, dir: dir}}
	input := &agentv1.Request{UsbFile: e.file()}
	_, needs, _, preview, err := t.importFromKey(ctx, input, e.files)
	if err == nil && preview != nil {
		if read := t.previews[preview.OperationId]; !bytes.Equal(read.digest[:], manifest) {
			delete(t.previews, preview.OperationId)
			err = errOtherExport
		}
	}
	if needs {
		err = errors.New("Le dossier d’export de cet ordinateur est protégé : celui d’un fichier d’organisation ne l’est pas.")
	}
	if err != nil {
		root.Close()
		if errors.Is(err, fs.ErrNotExist) {
			err = errOtherExport
		}
		return nil, err
	}
	e.read = preview
	return e, nil
}

func (e *keptExport) file() *agentv1.UsbFile {
	return &agentv1.UsbFile{BusId: "local", Path: "local/" + policybundle.FileName}
}

// applyKeptExport applies what e gives, chosen whole, as an import by the
// administrator; t.mu held. Neither the name of the computer nor its
// inventory number: a file serves many computers. Its people come after,
// once everything they need runs (applyKeptPeople).
func (t *policyTransfer) applyKeptExport(ctx context.Context, e *keptExport) error {
	s := &agentv1.TransferSelection{Purpose: e.read.Purpose, BaseState: e.read.BaseState, Organization: e.read.Organization, Computer: e.read.Computer, Apply: true, OperationId: e.read.OperationId}
	if !s.Organization && !s.Computer {
		return nil
	}
	_, _, _, _, err := t.importFolder(ctx, &agentv1.Request{UsbFile: e.file(), Transfer: s}, e.files, true)
	return err
}

// peopleAppliedName records the file whose people are on the computer, by
// its fingerprint, as appliedName its configurations.
const peopleAppliedName = "people-applied"

// fileOperation is the import operation of the people of the file of
// fingerprint: the same at each try, for an interrupted import to go on
// without making them twice (persons.Import).
func fileOperation(fingerprint [sha256.Size]byte) string {
	sum := sha256.Sum256(append([]byte("osixia-atoll organization people\x00"), fingerprint[:]...))
	return hex.EncodeToString(sum[:16])
}

// applyKeptPeople makes, on our ISO, on a new computer, the people of the
// export of the kept file, once its configurations are applied
// (applyKeptOrganization), before anything of anyone is served: at the
// start of osixia-atoll-agent, or at the welcome screen for a file brought
// there (useOrganizationFile): each with her policy and what the export
// gives her, let in without code (ARCHITECTURE.md 6.0.1, risk accepted), to
// open her space by choosing her unlock code, or, exported with an
// activation code, by typing it first (adoptSealedPerson). The people of a
// file before it, and the unnamed person a computer starts with, none of
// them started, go in the same write as hers come (persons.replace); a file without
// people brings that person back. Interrupted, it goes on at the next
// start, the record written last, what was prepared for people who did not
// come cleared (clearPrepared).
// It reports whether it changed the people.
func applyKeptPeople(ctx context.Context, dir string, t *policyTransfer, now time.Time) (bool, error) {
	if !t.iso || t.people == nil {
		return false, nil
	}
	if err := t.clearPrepared(ctx, dir); err != nil {
		return false, err
	}
	if !t.people.New() || t.store.Managed() {
		return false, nil
	}
	raw, err := readKept(filepath.Join(dir, orgfile.Name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	file, err := orgfile.Read(raw, now)
	if err != nil || file.Mdm != nil {
		return false, err
	}
	fingerprint := hex.EncodeToString(file.Fingerprint[:]) + "\n"
	// Its configurations first: a file whose export did not apply brings
	// no one.
	if b, err := os.ReadFile(filepath.Join(dir, appliedName)); err != nil || string(b) != fingerprint {
		return false, nil
	}
	if b, err := os.ReadFile(filepath.Join(dir, peopleAppliedName)); err == nil && string(b) == fingerprint {
		return false, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	operation := fileOperation(file.Fingerprint)
	var people []*agentv1.TransferPerson
	if len(file.ExportManifest) != 0 {
		export, err := t.readKeptExport(ctx, filepath.Join(dir, installmedia.OrganizationExportDir), file.ExportManifest)
		if err != nil {
			return false, err
		}
		defer t.closeKeptExport(export)
		people = export.read.People
		if len(people) != 0 {
			if err := t.people.FileImport(operation); err != nil {
				return false, err
			}
			err := t.importKeptPeople(ctx, dir, export, operation)
			if errors.Is(err, errRegistrySync) {
				// Leave the list of prepared people for the registry
				// that survives the restart.
				return false, err
			}
			if err := errors.Join(err, t.clearPreparedLocked(ctx, dir)); err != nil {
				return false, err
			}
		}
	}
	// Let in without code, the code of the administrator asked or not;
	// those exported with an activation code start with it.
	for _, id := range t.people.OfFile(operation) {
		if t.pending != nil && t.pending.Sealed(id) {
			continue
		}
		if err := t.admitted.Grant(id); err != nil {
			return false, err
		}
	}
	// Without people, the unnamed person again, in place of those of the
	// file before; with people, theirs are gone already.
	if len(people) == 0 {
		if err := t.people.RestoreDefault(); err != nil {
			return false, err
		}
	}
	return true, writeAtomic(filepath.Join(dir, peopleAppliedName), []byte(fingerprint))
}

// importKeptPeople imports the people of export, each with all the export
// gives her, under operation; t.mu held. The activation code that seals
// the data of each, drawn by the import, is kept by osixia-atoll-agent
// (keptCodes), for her to start without it.
func (t *policyTransfer) importKeptPeople(ctx context.Context, dir string, export *keptExport, operation string) error {
	if t.pending == nil || t.admitted == nil {
		return errors.New("people of the organization file: imports not available")
	}
	codes := keptCodes{path: filepath.Join(dir, keptCodesName)}
	t.keepActivation = codes.keep
	defer func() { t.keepActivation = nil }()
	t.people.onDrawn(func(ids []string) error {
		data, err := json.Marshal(preparedPeople{Version: 1, People: ids})
		if err != nil {
			return err
		}
		return writePending(filepath.Join(dir, preparedName), data)
	})
	defer t.people.onDrawn(nil)
	// Read under the operation of the file, not of this reading.
	t.previews[operation] = t.previews[export.read.OperationId]
	defer delete(t.previews, operation)
	s := proto.Clone(export.read).(*agentv1.TransferSelection)
	s.Organization, s.Computer, s.PublicName, s.InventoryNumber = false, false, false, false
	s.Apply, s.OperationId = true, operation
	_, _, _, _, err := t.importFolder(ctx, &agentv1.Request{UsbFile: export.file(), Transfer: s}, export.files, true)
	delete(t.codes, operation)
	return err
}

// preparedName records the people of an organization file being prepared,
// before anything is written under their identifiers, until they are on the
// computer: a cut before leaves nothing of them.
const preparedName = "people-preparing.json"

type preparedPeople struct {
	Version int      `json:"version"`
	People  []string `json:"people"`
}

// clearPrepared removes what a preparation cut, or failed, left for people
// who did not come: their policy, their admission, their data waiting and
// the code that opens it.
func (t *policyTransfer) clearPrepared(ctx context.Context, dir string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.clearPreparedLocked(ctx, dir)
}

// clearPreparedLocked is clearPrepared with t.mu held.
func (t *policyTransfer) clearPreparedLocked(ctx context.Context, dir string) error {
	path := filepath.Join(dir, preparedName)
	data, err := readSmall(path, 4<<10)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var f preparedPeople
	if err := strictjson.Unmarshal(data, &f); err != nil || f.Version != 1 || len(f.People) > maxPersons {
		log.Print("people of the organization file: record of their preparation not valid, dropped")
		return removeSynced(path)
	}
	codes := keptCodes{path: filepath.Join(dir, keptCodesName)}
	kept, err := codes.read()
	if err != nil {
		return err
	}
	forgotten := false
	for _, id := range f.People {
		// Come, removed since or not: hers.
		if !validPersonID(id) || t.people.Known(id) || t.people.WasRemoved(id) {
			continue
		}
		if t.pending != nil {
			if err := t.pending.Erase(ctx, id); err != nil {
				return err
			}
		}
		if t.admitted != nil {
			if err := t.admitted.Forget(id); err != nil {
				return err
			}
		}
		if err := t.store.Remove(id); err != nil {
			return err
		}
		if _, ok := kept[id]; ok {
			delete(kept, id)
			forgotten = true
		}
	}
	if forgotten {
		if err := codes.write(kept); err != nil {
			return err
		}
	}
	return removeSynced(path)
}

// keptCodesName keeps the activation codes that seal the data of the
// people of the organization file, by person, in the folder of the file,
// reserved to root.
const keptCodesName = "activation-codes.json"

type keptCodes struct{ path string }

type keptCodesFile struct {
	Version int               `json:"version"`
	People  map[string]string `json:"people"`
}

func (k keptCodes) read() (map[string]string, error) {
	data, err := readSmall(k.path, 64<<10)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	var f keptCodesFile
	if err := strictjson.Unmarshal(data, &f); err != nil || f.Version != 1 || len(f.People) > maxPersons*4 {
		return nil, errors.New("activation codes of the organization file: invalid file")
	}
	for id, code := range f.People {
		if _, ok := normalRecoveryCode(code); !validPersonID(id) || !ok {
			return nil, errors.New("activation codes of the organization file: invalid file")
		}
	}
	if f.People == nil {
		f.People = map[string]string{}
	}
	return f.People, nil
}

func (k keptCodes) write(people map[string]string) error {
	data, err := json.Marshal(keptCodesFile{Version: 1, People: people})
	if err != nil {
		return err
	}
	return writeAtomic(k.path, data)
}

func (k keptCodes) keep(id, code string) error {
	people, err := k.read()
	if err != nil {
		return err
	}
	people[id] = code
	return k.write(people)
}

// openKeptPeople opens, at each start, the data waiting for the people of
// the organization file by the codes kept: let in without code, they
// start without it. The code of one whose data is in her vault, or who is
// gone, is forgotten.
func openKeptPeople(dir string, t *policyTransfer) error {
	codes := keptCodes{path: filepath.Join(dir, keptCodesName)}
	people, err := codes.read()
	if err != nil || len(people) == 0 || t.pending == nil {
		return err
	}
	changed := false
	for id, code := range people {
		if !t.people.Known(id) || !t.pending.Exists(id) {
			delete(people, id)
			changed = true
			continue
		}
		if err := t.pending.Unlock(id, code); err != nil {
			log.Printf("people of the organization file: data of a person not opened: %v", err)
			continue
		}
		t.pending.Confirm(id)
	}
	if changed {
		// The registry may have just replaced the previous people.
		// Their codes must survive as long as they could come back.
		if err := syncDirectory(filepath.Dir(t.people.path)); err != nil {
			return err
		}
		return codes.write(people)
	}
	return nil
}

// readKept reads the kept file, a regular file of the agent's alone,
// bounded.
func readKept(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: not a file of the agent's alone", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, orgfile.Max+1))
	if err != nil {
		return nil, err
	}
	if len(b) > orgfile.Max {
		return nil, orgfile.ErrInvalid
	}
	return b, nil
}

// errNotNew refuses a file after enrollment or once a person has started
// or been chosen at the welcome screen.
var errNotNew = errors.New("Cet ordinateur n’accepte plus de fichier d’organisation.")

// errFileSession refuses, in a session added to a Linux, an organization
// file that names an MDM (ARCHITECTURE.md 2.1, « Gestion par un MDM »).
var errFileSession = errors.New("Ce fichier d’organisation sert à inscrire un ordinateur auprès de votre organisation, ce qui n’est possible que sur un ordinateur installé avec l’ISO d’Osixia Atoll. Rien n’a changé ici. Demandez à votre organisation un fichier prévu pour cet ordinateur.")

// fileAllowed refuses, out of our ISO, a file that names an MDM, whole: it
// carries neither an export nor an administrator code (orgfile.Read), so
// nothing in it would serve without its MDM.
func (t *policyTransfer) fileAllowed(file *orgfile.File) error {
	if file.Mdm != nil && !t.iso {
		return errFileSession
	}
	return nil
}

// errFileUse is said when an organization file fails for a reason only the
// log tells.
const errFileUse = "Ce fichier d’organisation n’a pas pu être utilisé. Réessayez."

// errNoExport refuses an organization file whose export is neither kept nor
// beside it on its key.
var errNoExport = errors.New("Les réglages qui vont avec ce fichier d’organisation ne sont ni sur cet ordinateur ni à côté de lui sur la clé. Demandez à votre organisation la clé qui les contient.")

// useOrganizationFile puts raw, an organization file brought on a key at
// at, in place of the kept one, on a new computer only, when it continues
// it (orgfile.Continues: signed by a key that a CA the kept one names
// certifies, and not older) and names no MDM out of our ISO (fileAllowed),
// then applies it as at a start: its export
// (applyKeptOrganization), kept or brought beside it (bringExport), then
// its people in place of those of the file before or of the unnamed person
// (applyKeptPeople, openKeptPeople), at once. The people change only at the
// welcome screen, no one chosen on « Qui êtes-vous ? » nor started, no
// vault open nor made: checked under their locks, held until the end.
// Interrupted, the next start ends it, as it ends the application of a
// kept file.
func useOrganizationFile(ctx context.Context, dir string, raw []byte, key keyFiles, at *agentv1.UsbFile, t *policyTransfer, newComputer bool, now time.Time) error {
	// Enrollment can finish before the first person starts. A pending
	// request alone does not install an MDM anchor.
	if !newComputer || t.store.Managed() {
		return errNotNew
	}
	// Not kept while the TPM is held (tpm_held.go): brought again once the
	// first start is over.
	if tpmHeld {
		return errTPMHeld
	}
	file, err := orgfile.Accept(raw, now)
	if err != nil {
		return errors.New("Ce fichier d’organisation n’est pas valide. Demandez-en un autre à votre organisation.")
	}
	if err := t.fileAllowed(file); err != nil {
		return err
	}
	kept, err := readKept(filepath.Join(dir, orgfile.Name))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		former, err := orgfile.Read(kept, now)
		if err != nil {
			return errors.New("Le fichier d’organisation conservé sur cet ordinateur n’est plus valide. Il ne peut pas être remplacé ici.")
		}
		if !file.Continues(former) {
			return errors.New("Ce fichier ne vient pas de l’organisation de cet ordinateur, ou il est plus ancien que le sien.")
		}
	}
	if t.iso && t.people != nil {
		if t.vaults != nil {
			release, err := t.vaults.holdUnstarted(ctx)
			if err != nil {
				return err
			}
			defer release()
		}
		release, err := t.people.holdForFile()
		if err != nil {
			return err
		}
		defer release()
		if !t.people.New() {
			return errNotNew
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if len(file.ExportManifest) != 0 && file.Mdm == nil {
		if err := t.bringExport(ctx, dir, key, at, file.ExportManifest); err != nil {
			log.Printf("organization file brought: %v", err)
			if room := roomError(err); room != nil {
				return room
			}
			if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) {
				return errors.New("Il manque de la place sur cet ordinateur pour les réglages de ce fichier d’organisation.")
			}
			return errNoExport
		}
	}
	if err := writeAtomic(filepath.Join(dir, orgfile.Name), raw); err != nil {
		return err
	}
	if _, err := applyKeptOrganization(ctx, dir, t, true, now); err != nil {
		return err
	}
	changed, err := applyKeptPeople(ctx, dir, t, now)
	if err != nil {
		return err
	}
	if err := openKeptPeople(dir, t); err != nil {
		return err
	}
	if changed {
		t.people.settleAfterFile()
		if t.changed != nil {
			t.changed()
		}
	}
	return nil
}

// holdUnstarted holds the vault of the person of this start, none open nor
// made, for an organization file that changes the people
// (useOrganizationFile): none opens nor is made until release. Its state
// asked again, a service that does not answer refuses.
func (v *vaults) holdUnstarted(ctx context.Context) (release func(), err error) {
	v.mu.Lock()
	if v.person() != "" {
		v.known = false
		v.refresh(ctx)
		if !v.available || v.open.Load() || v.state.GetExists() || v.state.GetOpen() {
			v.mu.Unlock()
			return nil, errNotNew
		}
	}
	return v.mu.Unlock, nil
}

// stagedExportPrefix begins the folders of an export brought beside an
// organization file, while it is copied, and of the one it replaces:
// removed, an interruption left them.
const stagedExportPrefix = ".export-"

// cleanStagedExports removes those an interruption left in dir; the kept
// one put aside and not replaced, put back.
func cleanStagedExports(dir string) {
	kept, former := filepath.Join(dir, installmedia.OrganizationExportDir), filepath.Join(dir, stagedExportPrefix+"former")
	if _, err := os.Lstat(kept); errors.Is(err, fs.ErrNotExist) {
		if err := os.Rename(former, kept); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("organization file: %v", err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagedExportPrefix) {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				log.Printf("organization file: %v", err)
			}
		}
	}
}

// bringExport makes the export folder of manifest, the print of its
// manifest that the organization file designates, the kept one: kept
// already, nothing more; otherwise the folder installmedia.
// OrganizationExportDir beside the file at on key (ARCHITECTURE.md 6.0),
// its manifest read and checked against the print before anything else,
// its files copied, each bounded (copyExport), read again as the kept one
// (readKeptExport), and only then put in its place.
func (t *policyTransfer) bringExport(ctx context.Context, dir string, key keyFiles, at *agentv1.UsbFile, manifest []byte) error {
	kept := filepath.Join(dir, installmedia.OrganizationExportDir)
	check := func(folder string) error {
		t.mu.Lock()
		defer t.mu.Unlock()
		export, err := t.readKeptExport(ctx, folder, manifest)
		if err == nil {
			t.closeKeptExport(export)
		}
		return err
	}
	keptErr := check(kept)
	if keptErr == nil {
		return nil
	}
	if key == nil || at == nil {
		return keptErr
	}
	cleanStagedExports(dir)
	staged, err := copyExport(ctx, dir, key, at, manifest)
	if err != nil {
		return fmt.Errorf("kept: %v; beside the file: %w", keptErr, err)
	}
	defer os.RemoveAll(staged)
	if err := check(staged); err != nil {
		return err
	}
	former := filepath.Join(dir, stagedExportPrefix+"former")
	if err := os.Rename(kept, former); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(staged, kept); err != nil {
		return errors.Join(err, os.Rename(former, kept))
	}
	if err := syncTransferDirectory(dir); err != nil {
		return err
	}
	return os.RemoveAll(former)
}

// copyExport copies the export folder beside the organization file at on
// key into a new folder of dir, which it gives: its manifest, of the print
// manifest, then the files it names, each checked
// (policybundle.Bundle.CopyPart), refused short, long, altered or missing;
// the place they take checked first. How far it is, in every response
// while it goes on (organizationExport).
func copyExport(ctx context.Context, dir string, key keyFiles, at *agentv1.UsbFile, manifest []byte) (_ string, err error) {
	bus, folder := at.BusId, path.Join(path.Dir(at.Path), installmedia.OrganizationExportDir)
	data, err := readWhole(ctx, key, bus, folder+"/"+policybundle.FileName, policybundle.MaxFile)
	if err != nil {
		return "", err
	}
	if print := sha256.Sum256(data); !bytes.Equal(print[:], manifest) {
		return "", errOtherExport
	}
	b, err := policybundle.Open(data, "")
	if err != nil {
		return "", err
	}
	parts, err := b.Parts()
	if err != nil {
		return "", err
	}
	needed := int64(len(data))
	for _, p := range parts {
		needed += p.Bound()
	}
	ctx, hold, err := computerRoom.take(ctx, computerRoom.common(uint64(max(needed, 0)))...)
	if err != nil {
		return "", err
	}
	defer func() { err = hold.end(err) }()
	copied, err := os.MkdirTemp(dir, stagedExportPrefix)
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(copied)
		}
	}()
	progress := policybundle.NewProgress(policybundle.PartsSize(parts), organizationExport.set)
	defer organizationExport.set(-1)
	if err := writeAtomic(filepath.Join(copied, policybundle.FileName), data); err != nil {
		return "", err
	}
	for _, p := range parts {
		if err := copyExportPart(ctx, filepath.Join(copied, p.Name), key, bus, folder+"/"+p.Name, b, p, progress.Add); err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", fmt.Errorf("%s: %w", p.Name, err)
		}
	}
	if err := syncTransferDirectory(copied); err != nil {
		return "", err
	}
	return copied, nil
}

// copyExportPart copies the file name of the key, p, to dest, checked as p
// says; a stream streamed.
func copyExportPart(ctx context.Context, dest string, key keyFiles, bus, name string, b *policybundle.Bundle, p policybundle.Part, counted func(int64)) error {
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	from := contextReader{ctx: ctx, r: &keyReader{usb: key, bus: bus, file: name, remaining: p.Bound() + 1}}
	if err := b.CopyPart(p, from, out, counted); err != nil {
		return err
	}
	return out.Sync()
}

// exportCopy is how far the copy of an export folder beside an
// organization file is, in percent, -1 without: one copy at a time
// (withOrganizationFile), each change a change of the state.
type exportCopy struct {
	mu      sync.Mutex
	percent int
}

var organizationExport = exportCopy{percent: -1}

func (e *exportCopy) set(p int) {
	e.mu.Lock()
	changed := e.percent != p
	e.percent = p
	e.mu.Unlock()
	if changed {
		stateChanges.bump()
	}
}

func (e *exportCopy) get() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.percent
}

// withExportCopy tells, in response, how far the copy is while it goes on.
func withExportCopy(response *agentv1.Response) *agentv1.Response {
	if p := organizationExport.get(); response != nil && p >= 0 {
		response.OrganizationExport = &agentv1.OrganizationExportCopy{Percent: uint32(p)}
	}
	return response
}

// withOrganizationFile serves ACTION_USE_ORGANIZATION_FILE: the file read
// on the side that holds the USB (keysSide), never by the interface, then
// its export beside it. It serves too the reading of the catalogues kept
// with it (keptCatalogs), those of the person served, served. transfer is
// the import of the computer, nil until it is ready.
func withOrganizationFile(call func(context.Context, *agentv1.Request) *agentv1.Response, usbNow func() *usbvm.Manager, computer func() storageFiles, dir string, policies *policystore.Store, transfer func() *policyTransfer, newComputer func() bool, served servedCatalogs) func(context.Context, *agentv1.Request) *agentv1.Response {
	var mu sync.Mutex
	kept := &keptCatalogs{dir: filepath.Join(dir, installmedia.OrganizationCatalogsDir), given: served.given}
	if policies != nil {
		kept.organization = policies.Organization
	}
	// While its response is awaited, the keys plugged in are read
	// (enrollment_follow.go), under the same lock as the actions.
	eligible := func() bool { return newComputer() && (policies == nil || !policies.Managed()) }
	followKeys := func(e *agentv1.Enrollment) {
		if e.GetStep() == agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE {
			enrollmentScreen.followKeys(&mu, usbNow, computer, eligible)
		}
	}
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if keptCatalogsRead(r) {
			return kept.read(r)
		}
		// The enrollment by a key of a new computer that no MDM manages
		// (enrollment_key.go), and where it is, in every response.
		if enrollmentAction(r.Action) {
			// Not while another organization file is taken.
			mu.Lock()
			managed := policies != nil && policies.Managed()
			err := enrollmentScreen.serve(ctx, r, keysSide(usbNow(), computer), offlineEnrollment.Load(), newComputer() && !managed, dir)
			mu.Unlock()
			response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = err.Error()
			}
			response.Enrollment = enrollmentScreen.view(offlineEnrollment.Load(), newComputer)
			followKeys(response.Enrollment)
			return withExportCopy(response)
		}
		// A new file for a computer no longer new, in the administrator
		// mode (reserved: withAdmin checks it before).
		if r.Action == agentv1.Action_ACTION_IMPORT_ORGANIZATION_FILE {
			mu.Lock()
			var changes []string
			err := errFileFromMDM
			if policies == nil || !policies.Managed() {
				side := keysSide(usbNow(), computer)
				var raw []byte
				if raw, err = read(side, r.UsbFile, agentv1.FileKind_FILE_KIND_ORGANIZATION_BOOTSTRAP); err == nil {
					if t := transfer(); t == nil {
						err = errors.New("Cet ordinateur n’est pas encore prêt. Réessayez dans un instant.")
					} else {
						newOne := newComputer()
						changes, err = importOrganizationFile(ctx, dir, raw, usbKeys{side}, r.UsbFile, t, newOne, time.Now())
						if err == nil && newOne {
							if err := followKeptOrganization(offlineEnrollment.Load(), dir, true); err != nil {
								log.Printf("enrollment: %v", err)
							}
						}
					}
				}
			}
			mu.Unlock()
			response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				log.Printf("organization file imported: %v", err)
				response.Error = agentipc.Tell("organization file", errFileUse, err).Error()
			} else {
				response.OrganizationChanges = changes
			}
			response.Enrollment = enrollmentScreen.view(offlineEnrollment.Load(), newComputer)
			return withExportCopy(response)
		}
		if r.Action != agentv1.Action_ACTION_USE_ORGANIZATION_FILE {
			response := call(ctx, r)
			if response != nil {
				response.Enrollment = enrollmentScreen.view(offlineEnrollment.Load(), newComputer)
				followKeys(response.Enrollment)
			}
			return withExportCopy(response)
		}
		mu.Lock()
		side := keysSide(usbNow(), computer)
		raw, err := read(side, r.UsbFile, agentv1.FileKind_FILE_KIND_ORGANIZATION_BOOTSTRAP)
		if err == nil {
			t := transfer()
			if t == nil {
				err = errors.New("Cet ordinateur n’est pas encore prêt. Réessayez dans un instant.")
			} else {
				err = useOrganizationFile(ctx, dir, raw, usbKeys{side}, r.UsbFile, t, newComputer(), time.Now())
			}
			// Accepted only on a new computer that no MDM manages: the
			// enrollment follows the file now kept (enrollment.go).
			if err == nil {
				if err := followKeptOrganization(offlineEnrollment.Load(), dir, true); err != nil {
					log.Printf("enrollment: %v", err)
				}
			}
		}
		mu.Unlock()
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			log.Printf("organization file: %v", err)
			response.Error = agentipc.Tell("organization file", errFileUse, err).Error()
		}
		response.Enrollment = enrollmentScreen.view(offlineEnrollment.Load(), newComputer)
		return response
	}
}
