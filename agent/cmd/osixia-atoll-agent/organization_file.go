package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

// The organization file the installation kept in data
// (installmedia.OrganizationDataDir), without an MDM: on a new computer,
// osixia-atoll-agent applies the export it designates, kept beside it
// (installmedia.OrganizationExportDir), as an import by the administrator,
// without any question (ARCHITECTURE.md 6.0, « Premier démarrage et
// inscription »): what it imposes is the administrator's choice. Both are
// checked again, as anything read from data: the file by its signature, the
// export by the print of its manifest, which the signature covers.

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
	if !newComputer {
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
	if err != nil {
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
	// undone, for this one's to take their place.
	if appliedBefore {
		if _, err := t.store.ImportOrganization(policy.Organization{}); err != nil {
			return false, fmt.Errorf("configuration of the organization: %w", err)
		}
		if _, err := t.store.ImportComputer(policy.Computer{}); err != nil {
			return false, fmt.Errorf("configuration of the computer: %w", err)
		}
	}
	if export != nil {
		if err := t.applyKeptExport(ctx, export); err != nil {
			return false, err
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
// inventory number: a file serves many computers. Its people are not
// created yet (AVANCEMENT.md).
func (t *policyTransfer) applyKeptExport(ctx context.Context, e *keptExport) error {
	s := &agentv1.TransferSelection{Purpose: e.read.Purpose, BaseState: e.read.BaseState, Organization: e.read.Organization, Computer: e.read.Computer, Apply: true, OperationId: e.read.OperationId}
	if len(e.read.People) != 0 {
		log.Printf("organization file: %d people in its export, not created yet", len(e.read.People))
	}
	if !s.Organization && !s.Computer {
		return nil
	}
	_, _, _, _, err := t.importFromKey(ctx, &agentv1.Request{UsbFile: e.file(), Transfer: s}, e.files)
	return err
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

// useOrganizationFile puts raw, an organization file brought on a key, in
// place of the kept one, on a new computer only, when it continues it
// (orgfile.Continues: the same key, or a new one the former signed, and not
// older), then applies the export it designates, which must be the one
// kept: none is brought with it yet.
func useOrganizationFile(ctx context.Context, dir string, raw []byte, t *policyTransfer, newComputer bool, now time.Time) error {
	if !newComputer {
		return errors.New("Quelqu’un est déjà venu sur cet ordinateur : son organisation ne change plus ici.")
	}
	file, err := orgfile.Read(raw, now)
	if err != nil {
		return errors.New("Ce fichier d’organisation n’est pas valide. Demandez-en un autre à votre organisation.")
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
	if len(file.ExportManifest) != 0 && file.Mdm == nil {
		t.mu.Lock()
		export, err := t.readKeptExport(ctx, filepath.Join(dir, installmedia.OrganizationExportDir), file.ExportManifest)
		if err == nil {
			t.closeKeptExport(export)
		}
		t.mu.Unlock()
		if err != nil {
			log.Printf("organization file brought: %v", err)
			return errors.New("Ce fichier d’organisation va avec des réglages qui ne sont pas sur cet ordinateur. Demandez à votre organisation la clé d’installation qui les contient.")
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, orgfile.Name), raw); err != nil {
		return err
	}
	_, err = applyKeptOrganization(ctx, dir, t, true, now)
	return err
}

// withOrganizationFile serves ACTION_USE_ORGANIZATION_FILE: the file read
// on the side that holds the USB (keysSide), never by the interface. It
// serves too the reading of the catalogues kept with it (keptCatalogs),
// those of the person served, served.
func withOrganizationFile(call func(context.Context, *agentv1.Request) *agentv1.Response, usbNow func() *usbvm.Manager, computer func() storageFiles, dir string, policies *policystore.Store, transfer *policyTransfer, newComputer func() bool, served servedCatalogs) func(context.Context, *agentv1.Request) *agentv1.Response {
	var mu sync.Mutex
	kept := &keptCatalogs{dir: filepath.Join(dir, installmedia.OrganizationCatalogsDir), given: served.given}
	if policies != nil {
		kept.organization = policies.Organization
	}
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if keptCatalogsRead(r) {
			return kept.read(r)
		}
		if r.Action != agentv1.Action_ACTION_USE_ORGANIZATION_FILE {
			return call(ctx, r)
		}
		mu.Lock()
		raw, err := read(keysSide(usbNow(), computer), r.UsbFile, agentv1.FileKind_FILE_KIND_ORGANIZATION_BOOTSTRAP)
		if err == nil {
			err = useOrganizationFile(ctx, dir, raw, transfer, newComputer(), time.Now())
		}
		mu.Unlock()
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			log.Printf("organization file: %v", err)
			response.Error = err.Error()
		}
		return response
	}
}
