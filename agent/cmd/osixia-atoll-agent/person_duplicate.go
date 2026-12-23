package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"syscall"

	"github.com/osixia/atoll/agent/internal/policybundle"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"google.golang.org/protobuf/proto"
)

// A local model follows exactly the export/import pipeline, with a private,
// encrypted spool instead of a USB key. No path or export password comes from
// the interface. The usual ACTION_IMPORT_POLICY administrator gate applies.
func (t *policyTransfer) duplicateResponse(ctx context.Context, r *agentv1.Request, call func(context.Context, *agentv1.Request) *agentv1.Response) *agentv1.Response {
	ctx, finish, err := t.beginTransfer(ctx, r.Id)
	if err != nil {
		return &agentv1.Response{Error: err.Error()}
	}
	defer finish()
	codes, warning, err := t.duplicatePerson(ctx, r)
	response := call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if err != nil {
		response.Error = transferError(err)
	} else {
		response.TransferActivations, response.Warning = codes, warning
	}
	return response
}

// errDuplicationForbidden refuses a duplication while the import is
// forbidden (forbidden says who); a forbidden export refuses it too, said
// as the export (ARCHITECTURE.md 8.6).
var errDuplicationForbidden = errors.New("La duplication de personnes est interdite par l’administrateur.")

func (t *policyTransfer) duplicatePerson(ctx context.Context, r *agentv1.Request) ([]*agentv1.TransferActivation, string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.iso {
		return nil, "", errOnePerson
	}
	if !t.store.Computer().ImportAllowed() {
		return nil, "", t.forbidden(errDuplicationForbidden, "import", "La duplication de personnes est interdite")
	}
	if !t.store.Computer().ExportAllowed() {
		return nil, "", t.forbidden(errExportForbidden, "export", "L’export est interdit")
	}
	s := r.Transfer
	if r.Id == "" || r.PersonId == "" || s == nil || s.Purpose != "model" || s.Organization || s.Computer || s.PublicName || s.InventoryNumber || len(s.People) != 1 || s.People[0] == nil || s.People[0].Key != r.PersonId || s.Apply || s.OperationId != "" || r.PolicyPassword != "" || r.Enabled || r.UsbDevice != "" || r.UsbFile != nil {
		return nil, "", errors.New("Choisissez une personne à dupliquer et les éléments à reprendre.")
	}
	if _, ok := cleanName(s.People[0].Name); !ok {
		return nil, "", errPersonName
	}
	if t.pending == nil || t.admitted == nil {
		return nil, "", errors.New("La préparation d’une nouvelle personne n’est pas disponible.")
	}
	// Replaying an already published operation must never create a second person.
	digest := sha256.Sum256([]byte("duplicate:" + r.Id))
	operation := hex.EncodeToString(digest[:16])
	t.people.mu.Lock()
	already := false
	for _, person := range t.people.f.People {
		already = already || person.ImportID == operation+":"+r.PersonId
	}
	t.people.mu.Unlock()
	if already {
		return nil, "", errors.New("Cette duplication est déjà enregistrée. Retrouvez la nouvelle personne dans Administration.")
	}
	if t.islets != nil {
		finish := t.islets.beginImageImport()
		defer finish()
	}
	dir, err := os.MkdirTemp(t.pending.dir, ".duplicate-")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(dir)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", err
	}
	defer root.Close()
	spool := &localModel{root: root, dir: dir}
	var omitted referenceOmissions
	folder, password, err := t.exportTo(ctx, r, &omitted, spool, true)
	err = spool.hold.end(err)
	if err != nil {
		return nil, "", err
	}

	input := &agentv1.Request{UsbFile: &agentv1.UsbFile{BusId: "local", Path: folder + "/" + policybundle.FileName}, PolicyPassword: password}
	_, _, _, selected, err := t.importFromKey(ctx, input, spool)
	if err != nil {
		return nil, "", err
	}
	readOperation := selected.OperationId
	t.previews[operation] = t.previews[readOperation]
	delete(t.previews, readOperation)
	defer delete(t.previews, operation)
	// The archive already contains only the explicit source selections, with
	// islet IDs translated to portable instance keys. Import all of those.
	selected = proto.Clone(selected).(*agentv1.TransferSelection)
	selected.OperationId = operation
	selected.Apply = true
	input.Transfer = selected
	warning, _, _, _, err := t.importFromKey(ctx, input, spool)
	if err != nil {
		return nil, "", err
	}
	codes := t.codes[operation]
	delete(t.codes, operation)
	if extra := omitted.message(); extra != "" {
		warning += " " + extra
	}
	return codes, warning, nil
}

// localModel only sees internally generated names in its own root-only folder.
// The payload and manifest are sealed before they reach this writer.
type localModel struct {
	root *os.Root
	dir  string
	// hold is the room of a duplication, until the copy is whole.
	hold *roomHold
}

func (k *localModel) Dir() string                                   { return "local" }
func (k *localModel) BeginExport(_, _ string) (exportWriter, error) { return k, nil }
func (k *localModel) Write(ctx context.Context, name string, source io.Reader, size int64) error {
	if name == "." || path.Base(name) != name || size < 0 {
		return errors.New("Nom de préparation invalide.")
	}
	f, err := k.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.CopyN(f, contextReader{ctx: ctx, r: source}, size)
	if copyErr == nil {
		copyErr = f.Sync()
	}
	return errors.Join(copyErr, f.Close())
}
func (k *localModel) ReadPart(bus, name string, offset uint64, length uint32) ([]byte, error) {
	if bus != "local" || path.Dir(name) != "local" || offset > 1<<63-1 || length > readPart {
		return nil, errors.New("Lecture de préparation invalide.")
	}
	f, err := k.root.OpenFile(path.Base(name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("Fichier de préparation invalide.")
	}
	data := make([]byte, int(length))
	n, err := f.ReadAt(data, int64(offset))
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return data[:n], err
}
func (k *localModel) ReadFile(bus, name string, max uint64) ([]byte, error) {
	if max > readPart {
		return nil, errors.New("Lecture de préparation trop grande.")
	}
	return k.ReadPart(bus, name, 0, uint32(max))
}
func (*localModel) WriteFiles(context.Context, string, string, []namedFile) (string, error) {
	return "", errors.New("Écriture indisponible.")
}
func (*localModel) Files([]string, uint64) ([]*usbvmv1.File, []string, error) {
	return nil, nil, errors.New("Lecture indisponible.")
}
