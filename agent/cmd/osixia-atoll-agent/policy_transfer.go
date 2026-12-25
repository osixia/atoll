package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/osixia/atoll/agent/internal/secretcode"
	"io"
	"path"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/osixia/atoll/agent/internal/admin"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	contract "github.com/osixia/atoll/contracts/enrollment"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/policy"
)

// The export of the policy to a key, and its import on
// another (ARCHITECTURE.md 8, policybundle), reserved to the administrator
// mode (withAdmin): the file of the policy and its files in a new folder,
// sealed by its own generated code, or a chosen password,
// or in clear when the person chose it, told of the danger. The import
// replaces the policy, preserves the administrator code, and
// enrols this computer with the certificates set beside it. osixia-atoll-agent
// reads and writes the key itself, through the USB VM; the interface only
// chooses the key or the file.

// minFilePassword bounds a password of the file alone, as the code.
const minFilePassword = admin.MinCode

// readPart is the size of a part read on the key.
const readPart = 256 << 10

// keyFiles are the files of the keys, as the USB VM reads and writes them;
// tests replace it.
type keyFiles interface {
	BeginExport(busID, dir string) (exportWriter, error)
	// WriteFiles writes files, by name, in a new folder dir of the key
	// busID, in that order, and gives the folder, partition first.
	WriteFiles(ctx context.Context, busID, dir string, files []namedFile) (string, error)
	ReadPart(busID, filePath string, offset uint64, length uint32) ([]byte, error)
	ReadFile(busID, filePath string, maxSize uint64) ([]byte, error)
	Files(extensions []string, maxSize uint64) (files []*usbvmv1.File, unreadable []string, err error)
}

type namedFile struct {
	name string
	data []byte
	size int64
	open func() (io.ReadCloser, error)
}

// usbKeys are the keys of the side that holds the USB (keysSide).
type usbKeys struct{ storageFiles }

func (k usbKeys) WriteFiles(ctx context.Context, busID, dir string, files []namedFile) (string, error) {
	w, err := k.NewWrite(busID, dir)
	if err != nil {
		return "", err
	}
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if f.open != nil {
			reader, err := f.open()
			if err != nil {
				return "", err
			}
			_, err = w.WriteReader(f.name, contextReader{ctx: ctx, r: reader}, f.size)
			reader.Close()
			if err != nil {
				return "", err
			}
		} else if _, err := w.Write(f.name, f.data); err != nil {
			return "", err
		}
	}
	return w.Dir(), nil
}

type policyTransfer struct {
	// start is what the window of the start applies, exported with the
	// configuration of the computer (startAccessibilityProposed).
	start    func() *agentv1.StartAccessibility
	sealer   *personaldir.Sealer
	reload   func()
	mu       sync.Mutex
	usbNow   func() keyFiles
	store    *policystore.Store
	person   func() string
	admin    *admin.Admin
	enrol    func(context.Context, [][]byte) int
	changed  func()
	now      func() time.Time
	people   *persons
	iso      bool
	islets   *islets
	vaults   *vaults
	recovery *adminRecovery
	pending  *pendingImports
	admitted *admissions
	codes    map[string][]*agentv1.TransferActivation
	previews map[string]previewRead
	journal  string
	runMu    sync.Mutex
	active   *transferRun
	// keepActivation keeps the activation code that seals the data of a
	// person before they are prepared: the people of an organization file
	// start without one, osixia-atoll-agent opening it for them
	// (organization_file.go). nil otherwise.
	keepActivation func(id, code string) error
	// exportActivations are the activation codes drawn by the export of
	// an organisation file, given once with it (transfer_activation.go).
	exportActivations []*agentv1.TransferActivation
	// computerMark is the mark of the last own private network of the
	// computer (vpn.Service.ComputerMark); nil before the networks open, as
	// at the first start, when it never had any.
	computerMark func() string
	// closedDefinition stands for libvirt in tests, nil otherwise
	// (managedIslets.closedDefinition).
	closedDefinition func(context.Context, envlist.Entry) (*vaultv1.ManagedBackup, error)
	// exportWork is where the vault service opens the workspaces of the
	// exports, vault.ExportWorkRoot when empty; moved by tests.
	exportWork string
	// readFolder opens the file of a folder of the MDM
	// (enrollment.Offline.ReadFolder); nil, none is read.
	readFolder func(raw []byte, anchor policy.MDMAnchor, lists *orgca.Lists, now time.Time) (*contract.Folder, error)
	// folderAccepted is told of the documents and the lists of a folder of
	// the MDM accepted, and whether they changed anything
	// (mdmClient.folderAccepted); nil for nothing.
	folderAccepted func(documents, lists [][]byte, changed bool)
}

func (t *policyTransfer) mark() string {
	if t.computerMark == nil {
		return ""
	}
	return t.computerMark()
}

func withPolicyTransfer(call func(context.Context, *agentv1.Request) *agentv1.Response, t *policyTransfer) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		switch r.Action {
		case agentv1.Action_ACTION_RECOVER_PENDING_IMPORT:
			if r.PersonId == "" && r.PolicyPassword == "" {
				response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
				if t.pending == nil || !t.iso {
					return response
				}
				people, err := t.pending.orphanOptions(r.AdminCode)
				if err != nil {
					response.Error = transferError(err)
				} else {
					response.Transfer = &agentv1.TransferSelection{People: people}
				}
				return response
			}
			activation, err := t.repairPendingImport(r.PersonId, r.AdminCode, r.PolicyPassword)
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = transferError(err)
			} else {
				response.TransferActivations = []*agentv1.TransferActivation{activation}
			}
			return response
		case agentv1.Action_ACTION_CANCEL_POLICY_TRANSFER:
			err := t.cancelTransfer(r.Id)
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = transferError(err)
			}
			return response
		case agentv1.Action_ACTION_COMPLETE_PERSON_IMPORT:
			err := t.completePersonalState(ctx)
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = transferError(err)
			}
			return response
		case agentv1.Action_ACTION_RESTORE_PERSON_DATA:
			var err error
			if t.pending == nil || t.vaults == nil || !t.vaults.open.Load() || t.admitted == nil || !t.admitted.isAdmitted(t.person()) || t.pending.NeedsCode(t.person()) {
				err = errVaultLocked
			} else {
				err = t.pending.Apply(ctx, t.person())
			}
			// The catalogs of the person now in their space: the islets
			// that follow are verified by them.
			if err == nil && t.reload != nil {
				t.reload()
			}
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = transferError(err)
			}
			return response
		case agentv1.Action_ACTION_EXPORT_POLICY:
			if r.UsbDevice == "" {
				response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
				options, err := t.optionsContext(ctx, r.AdminCode, r.Transfer)
				if err != nil {
					response.Error = transferError(err)
				} else {
					response.Transfer = options
				}
				return response
			}
			var omitted referenceOmissions
			runCtx, finish, err := t.beginTransfer(ctx, r.Id)
			if err != nil {
				return &agentv1.Response{Error: err.Error()}
			}
			defer finish()
			dir, code, activations, err := t.exportContext(runCtx, r, &omitted)
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			if err != nil {
				response.Error = transferError(err)
			} else {
				response.UsbFiles = []*agentv1.UsbFile{{BusId: r.UsbDevice, Path: dir}}
				response.PolicyExportCode = code
				response.TransferActivations = activations
				response.Warning = omitted.message()
			}
			return response
		case agentv1.Action_ACTION_IMPORT_POLICY:
			// Without a USB file, PersonId explicitly selects a local source.
			// This is still a model import, subject to the same administrator gate.
			if r.UsbFile == nil && r.PersonId != "" {
				return t.duplicateResponse(ctx, r, call)
			}
			runCtx := ctx
			if r.Transfer.GetApply() {
				var finish func()
				var err error
				runCtx, finish, err = t.beginTransfer(ctx, r.Id)
				if err != nil {
					return &agentv1.Response{Error: err.Error()}
				}
				defer finish()
			}
			warning, needs, code, preview, err := t.importArchive(runCtx, r)
			response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
			response.PolicyNeedsPassword, response.PolicyGeneratedCode = needs, code
			response.Transfer = preview
			if r.Transfer != nil {
				response.TransferActivations = t.takeCodes(r.Transfer.OperationId)
			}
			if err != nil {
				response.Error = transferError(err)
			} else {
				response.Warning = warning
			}
			return response
		}
		return call(ctx, r)
	}
}

func (t *policyTransfer) usb() (keyFiles, error) {
	usb := t.usbNow()
	if usb == nil {
		return nil, errors.New("Les clés USB ne sont pas disponibles sur cet ordinateur.")
	}
	return usb, nil
}

// export writes the policy on the key of r and gives the
// folder written, partition first.
func (t *policyTransfer) export(r *agentv1.Request) (string, string, error) {
	dir, code, _, err := t.exportContext(context.Background(), r, &referenceOmissions{})
	return dir, code, err
}

// The errors of the two locks of Paramètres avancés › Personnes.
var (
	errExportForbidden = errors.New("L’export est interdit par l’administrateur.")
	errImportForbidden = errors.New("L’import est interdit par l’administrateur.")
)

// forbidden is refusal, said « par votre organisation » when the MDM
// locks the setting key, as what, its subject, followed by who.
func (t *policyTransfer) forbidden(refusal error, key, what string) error {
	return lockedRefusal(refusal, t.store.ComputerSetBy(key), what)
}

// lockedRefusal is refusal, a refusal « par l’administrateur », said by
// what, its subject, followed by by when the MDM set it (policy.SetBy,
// ARCHITECTURE.md 8.2); errors.Is still finds refusal.
func lockedRefusal(refusal error, by, what string) error {
	return policy.Refused(refusal, by, what+" "+by+".")
}

// exportContext writes on a key; the options read before it, also by the
// duplication of a person, give nothing out and stay allowed.
// The activation codes of an export for an organisation file come back
// with it, once (exportActivations).
func (t *policyTransfer) exportContext(ctx context.Context, r *agentv1.Request, omitted *referenceOmissions) (string, string, []*agentv1.TransferActivation, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.store.Computer().ExportAllowed() {
		return "", "", nil, t.forbidden(errExportForbidden, "export", "L’export est interdit")
	}
	usb, err := t.usb()
	if err != nil {
		return "", "", nil, err
	}
	dir, code, err := t.exportTo(ctx, r, omitted, usb, false)
	activations := t.exportActivations
	t.exportActivations = nil
	if err != nil {
		return "", "", nil, err
	}
	return dir, code, activations, nil
}

// exportTo shares capture and sealing with local duplication. Its caller holds mu.
func (t *policyTransfer) exportTo(ctx context.Context, r *agentv1.Request, omitted *referenceOmissions, usb keyFiles, local bool) (folderOut, codeOut string, err error) {
	password := r.PolicyPassword
	generated := password == "" && !r.Enabled
	code := ""
	if generated {
		password, err = secretcode.New()
		if err != nil {
			return "", "", err
		}
		code = password
	} else if r.Enabled && password != "" {
		return "", "", errors.New("Choisissez une seule protection pour l’export.")
	} else if password != "" && (!utf8.ValidString(password) || utf8.RuneCountInString(password) < minFilePassword || len(password) > admin.MaxCode) {
		return "", "", errors.New("Choisissez un mot de passe de 8 caractères au moins.")
	}
	t.exportActivations = nil
	withCodes := r.Transfer.GetActivationCodes()
	if withCodes {
		if err := activationExportAllowed(r, local); err != nil {
			return "", "", err
		}
	}
	var private recoverykey.Keys
	needsData := false
	if r.Transfer != nil {
		for _, person := range r.Transfer.People {
			if person != nil && (person.Settings || person.Catalogs || personalSecret(person.Secrets) || len(person.Islets) > 0) && t.needsRecovery(person.Key) {
				needsData = true
			}
		}
	}
	if needsData && t.admin != nil && t.admin.State().Protected {
		if t.recovery == nil {
			return "", "", errNoRecovery
		}
		private, err = t.recovery.private(r.AdminCode)
		if err != nil {
			return "", "", err
		}
	}
	a, err := t.archive(r.Transfer, omitted, local)
	if err != nil {
		return "", "", err
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	bundle, err := policybundle.NewSealer(password, generated)
	if err != nil {
		return "", "", err
	}
	writer, err := usb.BeginExport(r.UsbDevice, policybundle.DirPrefix+t.now().Format("2006-01-02"))
	if err != nil {
		return "", "", err
	}
	openSource := func(id string) (exportSpace, func() error, error) {
		return t.sourceSpace(ctx, id, private)
	}
	activations, err := t.exportPeople(ctx, &a, openSource, bundle, writer, omitted, r.Id, withCodes)
	if err != nil {
		return "", "", err
	}
	for _, print := range a.Files() {
		data, err := t.store.File(print)
		if err != nil {
			return "", "", err
		}
		data, err = bundle.SealFile(print, data)
		if err != nil {
			return "", "", err
		}
		if err = writer.Write(ctx, print+policybundle.FileExt, bytes.NewReader(data), int64(len(data))); err != nil {
			return "", "", err
		}
	}
	file, err := bundle.Manifest(a)
	if err != nil {
		return "", "", err
	}
	// Forbidden meanwhile, as by the MDM, it stays without its manifest,
	// which makes it an export.
	if !t.store.Computer().ExportAllowed() {
		return "", "", t.forbidden(errExportForbidden, "export", "L’export est interdit")
	}
	if !local {
		if err := t.publishTransfer(ctx); err != nil {
			return "", "", err
		}
	} else if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if err = writer.Write(ctx, policybundle.FileName, bytes.NewReader(file), int64(len(file))); err != nil {
		return "", "", err
	}
	t.exportActivations = activations
	return writer.Dir(), code, nil
}

// importFrom imports the export of r: it tells what to say, or that a
// password is needed, and whether it is a generated export code.
func (t *policyTransfer) importArchive(ctx context.Context, r *agentv1.Request) (warning string, needs, code bool, preview *agentv1.TransferSelection, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.store.Computer().ImportAllowed() {
		return "", false, false, nil, t.forbidden(errImportForbidden, "import", "L’import est interdit")
	}
	usb, e := t.usb()
	if e != nil {
		return "", false, false, nil, e
	}
	return t.importFromKey(ctx, r, usb)
}

// importFromKey keeps all verification and publication identical for USB and local copies.
// Its caller holds mu.
func (t *policyTransfer) importFromKey(ctx context.Context, r *agentv1.Request, usb keyFiles) (warning string, needs, code bool, preview *agentv1.TransferSelection, err error) {
	return t.importFolder(ctx, r, usb, false)
}

// importFolder is importFromKey; ofFile, the folder is the export of the
// organization file kept, which its caller checked, applied by the rules of
// the file (applyFileArchive).
func (t *policyTransfer) importFolder(ctx context.Context, r *agentv1.Request, usb keyFiles, ofFile bool) (warning string, needs, code bool, preview *agentv1.TransferSelection, err error) {
	f := r.UsbFile
	if f == nil || path.Base(f.Path) != policybundle.FileName {
		return "", false, false, nil, errors.New("Choisissez le fichier " + policybundle.FileName + " de l’export.")
	}
	data, e := readWhole(ctx, usb, f.BusId, f.Path, policybundle.MaxFile)
	if e != nil {
		return "", false, false, nil, e
	}
	bundle, e := policybundle.Open(data, r.PolicyPassword)
	if errors.Is(e, policybundle.ErrNeedsPassword) {
		return "", true, bundle.GeneratedCode, nil, e
	}
	if errors.Is(e, policybundle.ErrMDM) {
		warning, preview, err = t.importMDMFolder(ctx, r, usb, path.Dir(f.Path), data)
		return warning, false, false, preview, err
	}
	if e != nil {
		return "", false, false, nil, e
	}
	preview = summary(bundle.Archive)
	digest := sha256.Sum256(data)
	if r.Transfer == nil || !r.Transfer.Apply {
		if preview.OperationId, e = t.notePreview(digest); e != nil {
			return "", false, false, nil, e
		}
		return "", false, false, preview, nil
	}
	if e := t.previewed(r.Transfer.OperationId, digest); e != nil {
		return "", false, false, nil, e
	}
	preview.OperationId = r.Transfer.OperationId
	imageKeys, keyErr := t.importImageKeys(bundle.Archive, r.Transfer, ofFile)
	if keyErr != nil {
		return "", false, false, preview, keyErr
	}
	releaseFiles := t.store.PinFiles(bundle.Files)
	defer releaseFiles()
	// Verify every attachment before publishing any imported document.
	dir := path.Dir(f.Path)
	if e := t.takeFiles(ctx, usb, f.BusId, dir, bundle.Files, bundle.OpenFile); e != nil {
		return "", false, false, preview, e
	}
	imageBundle := *bundle
	imageBundle.Archive = bundle.Archive
	if !r.Transfer.Organization {
		imageBundle.Archive.Organization = nil
	}
	imageBundle.Archive.Images, e = selectedImages(bundle.Archive, r.Transfer)
	if e != nil {
		return "", false, false, preview, e
	}
	if len(imageBundle.Archive.Images) != 0 && t.islets != nil {
		finish := t.islets.beginImageImport()
		defer finish()
	}
	if e = t.receiveImages(ctx, usb, f.BusId, dir, &imageBundle, imageKeys); e != nil {
		return "", false, false, preview, e
	}
	prepared := []*agentv1.TransferActivation{}
	defer func() {
		if err != nil {
			for _, item := range prepared {
				if !t.people.Known(item.Person) {
					if t.pending != nil {
						_ = t.pending.Discard(ctx, item.Person)
					}
					_ = t.store.Remove(item.Person)
					if t.admitted != nil {
						_ = t.admitted.Forget(item.Person)
					}
				}
			}
		}
	}()
	prepare := func(ctx context.Context, id string, person policybundle.Person) error {
		if person.Activation != nil {
			if t.pending == nil || t.admitted == nil {
				return errors.New("La reprise des données n’est pas disponible.")
			}
			prepared = append(prepared, &agentv1.TransferActivation{Person: id, Name: person.Name})
			return t.adoptSealedPerson(ctx, id, person, usb, f.BusId, dir)
		}
		if t.pending == nil || t.admitted == nil {
			if personalPayload(person) || len(person.Islets) > 0 && len(bundle.Archive.Images) > 0 {
				return errors.New("La reprise des données n’est pas disponible.")
			}
			return nil
		}
		code, e := t.admitted.NewCodeFor(id)
		if e != nil {
			return e
		}
		prepared = append(prepared, &agentv1.TransferActivation{Person: id, Name: person.Name, Code: code})
		if personalPayload(person) || len(person.Islets) > 0 && len(bundle.Archive.Images) > 0 {
			if t.keepActivation != nil {
				if e := t.keepActivation(id, code); e != nil {
					return e
				}
			}
			return t.pending.Prepare(ctx, id, code, person, bundle.Archive.Images, bundle, usb, f.BusId, dir)
		}
		return nil
	}
	var omitted referenceOmissions
	apply := t.applyArchive
	if ofFile {
		apply = t.applyFileArchive
	}
	if e = apply(ctx, bundle.Archive, r.Transfer, &omitted, prepare); e != nil {
		err = e
		return "", false, false, preview, e
	}
	if t.codes == nil {
		t.codes = map[string][]*agentv1.TransferActivation{}
	}
	t.codes[r.Transfer.OperationId] = prepared
	if t.changed != nil {
		t.changed()
	}
	warning = "Éléments importés."
	if message := omitted.message(); message != "" {
		warning += " " + message
	}
	return warning, false, false, preview, nil
}

// notePreview gives the token by which the export of digest, just read, may
// be applied.
func (t *policyTransfer) notePreview(digest [sha256.Size]byte) (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	if len(t.previews) >= 8 {
		clear(t.previews)
	}
	if t.previews == nil {
		t.previews = map[string]previewRead{}
	}
	t.previews[token] = previewRead{digest: digest, expires: t.now().Add(10 * time.Minute)}
	return token, nil
}

// previewed tells whether the export of digest is the one read under token.
func (t *policyTransfer) previewed(token string, digest [sha256.Size]byte) error {
	read, ok := t.previews[token]
	if !ok || read.digest != digest || t.now().After(read.expires) {
		return errors.New("Cet export a changé ou sa lecture est trop ancienne : relisez son contenu avant de l’importer.")
	}
	return nil
}

// takeFiles keeps the files of an export by their prints, read in dir on
// the key bus, each checked by open; the caller pins them.
func (t *policyTransfer) takeFiles(ctx context.Context, usb keyFiles, bus, dir string, prints []string, open func(print string, sealed []byte) ([]byte, error)) error {
	for _, print := range prints {
		sealed, err := readWhole(ctx, usb, bus, dir+"/"+print+policybundle.FileExt, policyFileMax)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New("Un fichier de cet export manque sur la clé.")
		}
		data, err := open(print, sealed)
		if err != nil {
			return err
		}
		for offset := 0; offset < len(data); offset += policystore.FilePart {
			end := min(offset+policystore.FilePart, len(data))
			if _, err := t.store.PutFile(print, uint64(offset), uint64(len(data)), data[offset:end]); err != nil {
				return err
			}
		}
	}
	return nil
}

// policyFileMax bounds a file of an export as it is on the key, sealed.
const policyFileMax = policybundle.MaxSealedFile

func networks(n int) string {
	if n == 1 {
		return "un réseau privé"
	}
	return strconv.Itoa(n) + " réseaux privés"
}

// readWhole reads the file at filePath of the key busID by parts, at most
// max bytes.
func readWhole(ctx context.Context, usb keyFiles, busID, filePath string, max int) ([]byte, error) {
	var data []byte
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		part, err := usb.ReadPart(busID, filePath, uint64(len(data)), readPart)
		if err != nil {
			return nil, err
		}
		if len(part) > readPart || len(data) > max-len(part) {
			return nil, errors.New("Ce fichier est trop grand.")
		}
		data = append(data, part...)
		if len(data) > max {
			return nil, errors.New("Ce fichier est trop grand.")
		}
		if len(part) < readPart {
			return data, nil
		}
	}
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

type previewRead struct {
	digest  [32]byte
	expires time.Time
}

func (t *policyTransfer) takeCodes(operation string) []*agentv1.TransferActivation {
	t.mu.Lock()
	defer t.mu.Unlock()
	codes := t.codes[operation]
	delete(t.codes, operation)
	return codes
}
