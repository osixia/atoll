package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/safedelete"
	"github.com/osixia/atoll/agent/internal/secretcode"
	"github.com/osixia/atoll/agent/internal/transferfiles"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/portable"
	"golang.org/x/sys/unix"
)

type pendingTicket struct {
	Fingerprint []byte `json:"fingerprint"`
	Nonce       []byte `json:"nonce"`
	Wrapped     []byte `json:"wrapped"`
	Recovery    []byte `json:"recovery,omitempty"`
	// RecoveryKey is the print of the key of the administrator Recovery
	// is sealed for: a former one is kept while data waits for it
	// (ARCHITECTURE.md 12.10).
	RecoveryKey string `json:"recoveryKey,omitempty"`
	// Bound is the key, in its export, of a person sealed under her
	// activation code, adopted as it is (transfer_activation.go): the
	// envelope is bound to it until her code settles it.
	Bound string `json:"bound,omitempty"`
}
type pendingImport struct {
	ticket  pendingTicket
	opened  *policybundle.Bundle
	allowed bool
}
type pendingImports struct {
	imageKeys       func(string, catalogtrust.File) []isletfile.Key
	imageUnverified func(string) bool
	imageRevoked    func() []string
	sealer          *personaldir.Sealer
	mu              sync.Mutex
	dir             string
	uid             int
	spaces          string
	vaultImages     string
	recovery        *adminRecovery
	entries         map[string]*pendingImport
	view            atomic.Pointer[map[string]bool]
	quarantined     atomic.Int32
}

func openPendingImports(dir string, uid int, recovery *adminRecovery) (*pendingImports, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	p := &pendingImports{dir: dir, uid: uid, spaces: agentipc.Spaces, recovery: recovery, entries: map[string]*pendingImport{}}
	list, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(list) > 128 {
		return nil, errors.New("Trop d’imports en attente.")
	}
	for _, e := range list {
		if strings.HasPrefix(e.Name(), ".orphan-") {
			p.quarantined.Add(1)
			continue
		}
		if strings.HasPrefix(e.Name(), ".complete-") || strings.HasPrefix(e.Name(), ".pending-") || strings.HasPrefix(e.Name(), ".duplicate-") {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return nil, err
			}
			continue
		}
		if !e.IsDir() || !validPersonID(e.Name()) {
			continue
		}
		entry, err := readPendingImport(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		p.entries[e.Name()] = entry
	}
	p.publish()
	return p, nil
}

func readPendingImport(dir string) (*pendingImport, error) {
	raw, err := readSmall(filepath.Join(dir, "activation.json"), 16<<10)
	if err != nil {
		return nil, err
	}
	var ticket pendingTicket
	if json.Unmarshal(raw, &ticket) != nil || len(ticket.Fingerprint) != 32 || len(ticket.Nonce) != 12 || len(ticket.Wrapped) != secretcode.Length+16 || len(ticket.Recovery) > 8192 || len(ticket.RecoveryKey) > 64 || ticket.RecoveryKey != "" && len(ticket.Recovery) == 0 || ticket.Bound != "" && !validExportKey(ticket.Bound) {
		return nil, errors.New("Un import en attente est invalide.")
	}
	return &pendingImport{ticket: ticket}, nil
}
func activationAEAD(id, code string) (cipher.AEAD, error) {
	key := sha256.Sum256([]byte("osixia-atoll pending activation v1\x00" + id + "\x00" + code))
	defer clear(key[:])
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func (p *pendingImports) ticket(id, code, content string) (pendingTicket, error) {
	aead, err := activationAEAD(id, code)
	if err != nil {
		return pendingTicket{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return pendingTicket{}, err
	}
	fingerprint := sha256.Sum256([]byte(code))
	t := pendingTicket{Fingerprint: fingerprint[:], Nonce: nonce, Wrapped: aead.Seal(nil, nonce, []byte(content), []byte(id))}
	if p.recovery != nil {
		if public := p.recovery.Public(); len(public) > 0 {
			t.Recovery, err = recoverykey.Seal(public, []byte(content))
			t.RecoveryKey = recoverykey.Print(public)
		}
	}
	return t, err
}
func (p *pendingImports) publish() {
	view := map[string]bool{}
	for id, e := range p.entries {
		view[id] = !e.allowed
	}
	p.view.Store(&view)
}
func (p *pendingImports) Exists(id string) bool {
	view := p.view.Load()
	if view == nil {
		return false
	}
	_, ok := (*view)[id]
	return ok
}
func (p *pendingImports) NeedsCode(id string) bool {
	view := p.view.Load()
	return view != nil && (*view)[id]
}
func (p *pendingImports) Unlock(id, typed string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[id]
	if e == nil {
		return nil
	}
	code, ok := secretcode.Normalize(typed)
	if !ok {
		return errAdmissionWrong
	}
	fingerprint := sha256.Sum256([]byte(code))
	if subtle.ConstantTimeCompare(e.ticket.Fingerprint, fingerprint[:]) != 1 {
		return errAdmissionWrong
	}
	if e.opened != nil {
		return nil
	}
	if e.ticket.Bound != "" {
		if err := p.settle(id, code, e); err != nil {
			return err
		}
	}
	aead, err := activationAEAD(id, code)
	if err != nil {
		return err
	}
	content, err := aead.Open(nil, e.ticket.Nonce, e.ticket.Wrapped, []byte(id))
	if err != nil {
		return errors.New("Les données à reprendre ne peuvent pas être ouvertes.")
	}
	defer clear(content)
	header, err := readSmall(filepath.Join(p.dir, id, policybundle.FileName), policybundle.MaxFile)
	if err != nil {
		return err
	}
	opened, err := policybundle.Open(header, string(content))
	if err != nil {
		return err
	}
	if len(opened.Archive.People) != 1 || opened.Archive.People[0].Key != id {
		return errors.New("Ces données ne sont pas celles de cette personne.")
	}
	e.opened = opened
	p.publish()
	return nil
}

// pendingStreams are the images and the files Prepare keeps for person.
func pendingStreams(person policybundle.Person, images []policybundle.Image) ([]policybundle.Image, []portable.File, error) {
	images, err := personalImportImages(person, images)
	if err != nil {
		return nil, nil, err
	}
	streams := slices.Clone(person.Files)
	for _, im := range images {
		m, err := isletfile.ParseManifest(im.Manifest)
		if err != nil {
			return nil, nil, err
		}
		streams = append(streams, portable.File{Print: m.Disk.SHA256, Size: m.Disk.Size})
	}
	return images, streams, nil
}

// pendingRoom is what Prepare, or Adopt, writes for person.
func pendingRoom(person policybundle.Person, images []policybundle.Image) (uint64, error) {
	var needed uint64
	if person.Activation != nil {
		for _, s := range person.Activation.Streams {
			needed += uint64(max(s.Size, 0))
		}
		return needed, nil
	}
	_, streams, err := pendingStreams(person, images)
	return streamsRoom(streams), err
}

// streamsRoom is what files take once sealed, each once.
func streamsRoom(files []portable.File) uint64 {
	var needed uint64
	sized := map[string]bool{}
	protected := &policybundle.Bundle{Protected: true}
	for _, file := range files {
		if !sized[file.Print] {
			sized[file.Print] = true
			needed += uint64(max(streamSize(protected, file.StoredSize()), 0))
		}
	}
	return needed
}

// Prepare re-encrypts directly from the USB stream. No plaintext is left on
// disk while the new person has not made their own vault. The import holds
// the room of all its people before (applyArchive).
func (p *pendingImports) Prepare(ctx context.Context, id, activation string, person policybundle.Person, images []policybundle.Image, source *policybundle.Bundle, usb keyFiles, bus, folder string) (err error) {
	images, streams, err := pendingStreams(person, images)
	if err != nil {
		return err
	}
	if len(streams) == 0 && len(person.Agent) == 0 && person.Catalogs == nil {
		return nil
	}
	if p.recovery != nil {
		release := p.recovery.retainImport()
		defer release()
	}
	defer func() {
		if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) {
			err = errors.New("Il manque de la place sur cet ordinateur. Libérez de la place, puis relancez l’import.")
		}
	}()
	content, err := secretcode.New()
	if err != nil {
		return err
	}
	target, err := policybundle.NewSealer(content, true)
	if err != nil {
		return err
	}
	ticket, err := p.ticket(id, activation, content)
	content = ""
	if err != nil {
		return err
	}
	prepared, err := os.MkdirTemp(p.dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(prepared)
	seen := map[string]bool{}
	for _, file := range streams {
		if seen[file.Print] {
			continue
		}
		seen[file.Print] = true
		out, err := os.OpenFile(filepath.Join(prepared, file.Print+".stream"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		err = func() error {
			defer out.Close()
			raw := &keyReader{usb: usb, bus: bus, file: filepath.ToSlash(filepath.Join(folder, file.Print+".stream")), remaining: streamSize(source, file.StoredSize()) + 1}
			reader, writer := io.Pipe()
			go func() {
				writer.CloseWithError(source.OpenStream(file.Print, file.StoredSize(), contextReader{ctx: ctx, r: raw}, writer))
			}()
			defer reader.Close()
			if err := target.SealStream(file.Print, file.StoredSize(), contextReader{ctx: ctx, r: reader}, out); err != nil {
				return err
			}
			return out.Sync()
		}()
		if err != nil {
			return err
		}
	}
	person.Key = id
	header, err := target.Manifest(policybundle.Archive{Purpose: "restore", People: []policybundle.Person{person}, Images: images})
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(prepared, policybundle.FileName), header); err != nil {
		return err
	}
	raw, err := json.Marshal(ticket)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(prepared, "activation.json"), raw); err != nil {
		return err
	}
	destination := filepath.Join(p.dir, id)
	if err := os.Rename(prepared, destination); err != nil {
		return err
	}
	directory, err := os.Open(p.dir)
	if err != nil {
		return err
	}
	err = directory.Sync()
	directory.Close()
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.entries[id] = &pendingImport{ticket: ticket}
	p.publish()
	p.mu.Unlock()
	return nil
}

// Apply publishes the complete decrypted tree inside the new vault, never in
// an unprotected temporary space. The UI consumes the package as the account.
func (p *pendingImports) Apply(ctx context.Context, id string) (err error) {
	defer func() {
		if err == nil {
			p.forgetFormer(ctx)
		}
	}()
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[id]
	if e == nil {
		return nil
	}
	if e.opened == nil || !e.allowed {
		return errAdmissionCode
	}
	person := e.opened.Archive.People[0]
	space := filepath.Join(p.spaces, id)
	header, err := readSmall(filepath.Join(p.dir, id, policybundle.FileName), policybundle.MaxFile)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(header)
	packageID := hex.EncodeToString(hash[:])
	if p.published(id, space, packageID) {
		return p.commit(id)
	}
	defer func() {
		if room := roomError(err); room != nil {
			err = agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_NO_ROOM, room.Error()+" Les données en attente sont conservées.")
			return
		}
		if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) {
			err = errors.New("Il manque de la place dans votre espace. Les données en attente sont conservées. Libérez de la place, puis reprenez l’import.")
		}
	}()
	layout := portable.Package{Files: person.Files, SourceIslets: person.SourceIslets, SourceLayers: person.SourceLayers}
	if tokens := len(person.Agent["catalog-tokens.json"]); tokens > 0 {
		layout.Files = append(slices.Clone(layout.Files), portable.File{Path: "catalogs/tokens.json", Size: int64(tokens)})
	}
	needed, copies := layout.RestoreCopies()
	for _, im := range e.opened.Archive.Images {
		m, err := isletfile.ParseManifest(im.Manifest)
		if err != nil {
			return err
		}
		needed += m.Disk.Size
	}
	// In the vault, the package stays while an islet is made of it: its
	// files staged, then its disk. On data, the ciphertext still waiting
	// goes before these copies.
	needs := []roomNeed{{dir: space, bytes: uint64(max(needed+2*copies, 0)), own: true}}
	for _, n := range computerRoom.common(uint64(max(needed, 2*copies, 0))) {
		needs = append(needs, n)
	}
	ctx, hold, err := computerRoom.take(ctx, needs...)
	if err != nil {
		return err
	}
	defer func() { err = hold.end(err) }()
	if err := p.applyPersonalImages(ctx, id, space, e.opened); err != nil {
		return err
	}
	stage, err := transferfiles.NewStage(space)
	if err != nil {
		return err
	}
	defer stage.Close()
	for _, file := range person.Files {
		input, err := os.OpenFile(filepath.Join(p.dir, id, file.Print+".stream"), os.O_RDONLY, 0)
		if err != nil {
			return err
		}
		staged := file
		staged.Path = "content/" + file.Path
		output, err := stage.Create(staged)
		if err != nil {
			input.Close()
			return err
		}
		sparse := portable.NewWriter(output, file)
		err = e.opened.OpenStream(file.Print, file.StoredSize(), contextReader{ctx: ctx, r: input}, sparse)
		input.Close()
		if err == nil {
			err = sparse.Finish()
		}
		output.Close()
		if err != nil {
			return err
		}
	}
	if person.Catalogs != nil {
		if err := p.sealCatalogs(id, space, *person.Catalogs); err != nil {
			return err
		}
	}
	if len(person.Agent) > 0 {
		if p.sealer == nil {
			return errors.New("La protection des réglages importés n’est pas disponible.")
		}
		if raw := person.Agent["catalog-tokens.json"]; len(raw) > 0 {
			sum := sha256.Sum256(raw)
			file := portable.File{Path: "catalogs/tokens.json", Print: hex.EncodeToString(sum[:]), Size: int64(len(raw))}
			target := file
			target.Path = "content/" + file.Path
			output, err := stage.Create(target)
			if err != nil {
				return err
			}
			_, err = output.Write(raw)
			if err == nil {
				err = output.Sync()
			}
			output.Close()
			if err != nil {
				return err
			}
			person.Files = append(person.Files, file)
		}
		private, err := personaldir.Open(space, p.uid)
		if err != nil {
			return err
		}
		state := transferredState{Agent: maps.Clone(person.Agent), SourceIslets: person.SourceIslets}
		delete(state.Agent, "catalog-tokens.json")
		raw, err := json.Marshal(state)
		if err != nil {
			private.Close()
			return err
		}
		err = p.sealer.Seal(private, id).Write(transferStateFile, raw)
		private.Close()
		if err != nil {
			return err
		}
	}
	// The prints of the disks and firmware of its islets, sealed before the
	// session receives the package it can change (ARCHITECTURE.md 8.6).
	if restores := portableRestores(packageID, person); len(restores.Islets) > 0 {
		if p.sealer == nil {
			return errors.New("La protection des îlots importés n’est pas disponible.")
		}
		private, err := personaldir.Open(space, p.uid)
		if err != nil {
			return err
		}
		err = writePortableRestore(p.sealer.Seal(private, id), restores)
		private.Close()
		if err != nil {
			return err
		}
	}
	// Only public preparation metadata is handed to the session. Policy
	// passwords stay in the agent, outside the person's readable files.
	descriptor := portable.Package{Format: portable.PackageFormat, PackageID: packageID, Files: person.Files, SourceIslets: person.SourceIslets, SourceLayers: person.SourceLayers}
	if err := descriptor.Validate(); err != nil {
		return err
	}
	metadata, err := json.Marshal(descriptor)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(metadata)
	f, err := stage.Create(transferfiles.File{Path: "manifest.json", Print: fmt.Sprintf("%x", sum), Size: int64(len(metadata))})
	if err != nil {
		return err
	}
	if _, err = f.Write(metadata); err == nil {
		err = f.Sync()
	}
	f.Close()
	if err != nil {
		return err
	}
	var st syscall.Stat_t
	if err := syscall.Stat(space, &st); err != nil {
		return err
	}
	if st.Uid != uint32(p.uid) {
		return errors.New("Ce coffre n’appartient pas au compte attendu.")
	}
	if err := writePending(filepath.Join(p.dir, id, "publishing"), []byte(packageID)); err != nil {
		return err
	}
	if err := stage.Publish(filepath.Join(space, ".atoll-import"), p.uid, int(st.Gid)); err != nil {
		return err
	}
	return p.commit(id)
}

// checkTransferSpace rejects transfers whose payload alone cannot fit.
// Concurrent writes, allocation overhead and a sparse vault's backing
// filesystem can still produce ENOSPC during the actual copy.
func checkTransferSpace(dir string, needed int64) error {
	var space unix.Statfs_t
	if err := unix.Statfs(dir, &space); err != nil {
		return err
	}
	return checkTransferFree(space, needed)
}

func checkTransferFree(space unix.Statfs_t, needed int64) error {
	block := int64(space.Frsize)
	if block <= 0 {
		block = int64(space.Bsize)
	}
	if block <= 0 {
		return errors.New("La place disponible ne peut pas être vérifiée.")
	}
	if needed > 0 && uint64((needed-1)/block+1) > space.Bavail {
		return unix.ENOSPC
	}
	return nil
}

// UnlockByAdministrator opens the data waiting for the person id by the
// administrator code, and their key under its code (keyPIN) when the
// computer requires one, asked without p.mu.
func (p *pendingImports) UnlockByAdministrator(ctx context.Context, id, code, keyPIN string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[id]
	if e == nil {
		return nil
	}
	if p.recovery == nil || len(e.ticket.Recovery) == 0 {
		return errors.New("Utilisez le code d’activation remis pour ces données.")
	}
	p.mu.Unlock()
	private, err := p.recovery.privateProved(ctx, code, keyPIN, nil)
	p.mu.Lock()
	if err != nil {
		return err
	}
	if p.entries[id] != e {
		return errPersonUnknown
	}
	content, err := private.Open(e.ticket.Recovery)
	if err != nil {
		return err
	}
	defer clear(content)
	raw, err := readSmall(filepath.Join(p.dir, id, policybundle.FileName), policybundle.MaxFile)
	if err != nil {
		return err
	}
	bundle, err := policybundle.Open(raw, string(content))
	if err != nil {
		return err
	}
	if len(bundle.Archive.People) != 1 || bundle.Archive.People[0].Key != id {
		return errPersonUnknown
	}
	e.opened = bundle
	p.publish()
	return nil
}
func (p *pendingImports) Rekey(id, administratorCode string) (_ string, err error) {
	// Sealed for the key of now, the data no longer holds a former key.
	defer func() {
		if err == nil {
			p.forgetFormer(context.Background())
		}
	}()
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[id]
	if e == nil {
		return "", errPersonUnknown
	}
	if p.recovery == nil || len(e.ticket.Recovery) == 0 {
		return "", errors.New("Conservez le code d’activation remis : cet ordinateur n’a pas d’autre accès aux données en attente.")
	}
	if administratorCode == "" {
		return "", errors.New("Confirmez le code administrateur pour remplacer le code qui protège les données à reprendre.")
	}
	private, err := p.recovery.private(administratorCode)
	if err != nil {
		return "", err
	}
	content, err := private.Open(e.ticket.Recovery)
	if err != nil {
		return "", err
	}
	defer clear(content)
	code, err := secretcode.New()
	if err != nil {
		return "", err
	}
	next, err := p.ticket(id, code, string(content))
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return "", err
	}
	if err = writePending(filepath.Join(p.dir, id, "activation.json"), raw); err != nil {
		return "", err
	}
	e.ticket, e.opened, e.allowed = next, nil, false
	p.publish()
	return code, nil
}
func (p *pendingImports) Discard(ctx context.Context, id string) (err error) {
	defer func() {
		if err == nil {
			p.forgetFormer(ctx)
		}
	}()
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := os.Stat(filepath.Join(p.dir, id)); errors.Is(err, os.ErrNotExist) {
		delete(p.entries, id)
		p.publish()
		return nil
	}
	return p.commit(id)
}

// forgetFormer drops a former key of the administrator only the data no
// longer waiting, or now sealed for the key of now, was sealed for
// (ARCHITECTURE.md 12.10); without p.mu, which the reading of what is
// still sealed takes. Not ended with the request or the import that
// called it, which would leave every former key kept until the next
// forgetting, but bounded.
func (p *pendingImports) forgetFormer(ctx context.Context) {
	if p.recovery == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), forgetFormerTimeout)
	defer cancel()
	p.recovery.forget(ctx)
}

// forgetFormerTimeout bounds the reading of the tokens of the vaults.
const forgetFormerTimeout = time.Minute

func (p *pendingImports) Confirm(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.entries[id]; e != nil && e.opened != nil {
		e.allowed = true
		p.publish()
	}
}
func (p *pendingImports) Relock(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.entries[id]; e != nil {
		e.allowed = false
		e.opened = nil
		p.publish()
	}
}

func writePending(name string, data []byte) error {
	if err := writeAtomic(name, data); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func (p *pendingImports) published(id, space, packageID string) bool {
	prepared, err := readSmall(filepath.Join(p.dir, id, "publishing"), 64)
	if err != nil || string(prepared) != packageID {
		return false
	}
	tree, err := transferfiles.Open(space, p.uid)
	if err != nil {
		return false
	}
	defer tree.Close()
	file, err := tree.Read(".atoll-import/manifest.json")
	if err != nil {
		return false
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, policybundle.MaxFile+1))
	if err != nil || len(raw) > policybundle.MaxFile {
		return false
	}
	var marker struct {
		PackageID string `json:"packageID"`
	}
	return json.Unmarshal(raw, &marker) == nil && marker.PackageID == packageID
}
func (p *pendingImports) commit(id string) error {
	name := filepath.Join(p.dir, id)
	completed := filepath.Join(p.dir, ".complete-"+id)
	if err := os.Rename(name, completed); err != nil {
		return err
	}
	delete(p.entries, id)
	p.publish()
	directory, err := os.Open(p.dir)
	if err != nil {
		return err
	}
	err = directory.Sync()
	directory.Close()
	if err != nil {
		return err
	}
	return os.RemoveAll(completed)
}

// RecoveryPrints are the prints of the keys of the administrator the data
// waiting, quarantined included, is sealed for; false when one is not
// known or not read: every former key is then kept (adminRecovery.designated).
func (p *pendingImports) RecoveryPrints() (map[string]bool, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	list, err := os.ReadDir(p.dir)
	if err != nil {
		return nil, false
	}
	prints := map[string]bool{}
	for _, e := range list {
		id := strings.TrimPrefix(e.Name(), ".orphan-")
		if !e.IsDir() || !validPersonID(id) {
			continue
		}
		entry, err := readPendingImport(filepath.Join(p.dir, e.Name()))
		if err != nil {
			return nil, false
		}
		switch {
		case len(entry.ticket.Recovery) == 0:
		case entry.ticket.RecoveryKey == "":
			return nil, false
		default:
			prints[entry.ticket.RecoveryKey] = true
		}
	}
	return prints, true
}

func (p *pendingImports) Any() bool {
	view := p.view.Load()
	return p.quarantined.Load() > 0 || view != nil && len(*view) > 0
}

// ReconcilePeople keeps imports without a registry entry in quarantine.
// If the same identifier comes back in the registry, its original ticket
// is required again before anything can be decrypted.
func (p *pendingImports) ReconcilePeople(known func(string) bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	list, err := os.ReadDir(p.dir)
	if err != nil {
		return err
	}
	for _, e := range list {
		id, orphan := strings.CutPrefix(e.Name(), ".orphan-")
		if !orphan || !e.IsDir() || !validPersonID(id) || !known(id) || p.entries[id] != nil {
			continue
		}
		source := filepath.Join(p.dir, e.Name())
		entry, err := readPendingImport(source)
		if err != nil {
			return err
		}
		if err := unix.Renameat2(unix.AT_FDCWD, source, unix.AT_FDCWD, filepath.Join(p.dir, id), unix.RENAME_NOREPLACE); err != nil {
			return err
		}
		p.entries[id] = entry
		p.quarantined.Add(-1)
	}
	for id := range p.entries {
		if !known(id) {
			target := filepath.Join(p.dir, ".orphan-"+id)
			if err := unix.Renameat2(unix.AT_FDCWD, filepath.Join(p.dir, id), unix.AT_FDCWD, target, unix.RENAME_NOREPLACE); err != nil {
				return err
			}
			p.quarantined.Add(1)
			delete(p.entries, id)
		}
	}
	p.publish()
	dir, err := os.Open(p.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Erase deliberately removes a retired person's pending data, including an
// orphan quarantined at startup. Repair must never resurrect that identity.
func (p *pendingImports) Erase(ctx context.Context, id string) error {
	if !validPersonID(id) {
		return errPersonUnknown
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.entries[id]; e != nil {
		e.allowed = false
		e.opened = nil
	}
	for _, name := range []string{id, ".orphan-" + id, ".complete-" + id} {
		_, before := os.Lstat(filepath.Join(p.dir, name))
		if err := safedelete.Remove(ctx, p.dir, name); err != nil {
			return err
		}
		if name == ".orphan-"+id && before == nil {
			p.quarantined.Add(-1)
		}
	}
	delete(p.entries, id)
	p.publish()
	return nil
}

// sealCatalogs keeps in the new space of id, at space, the catalogs the
// person brings, checked again and sealed as osixia-atoll-agent keeps them
// (ARCHITECTURE.md 8.6, 12.9).
func (p *pendingImports) sealCatalogs(id, space string, f catalogtrust.File) error {
	if p.sealer == nil {
		return errors.New("La protection des réglages importés n’est pas disponible.")
	}
	raw, err := f.Encode()
	if err != nil {
		return err
	}
	if _, err := catalogtrust.Decode(raw); err != nil {
		return err
	}
	private, err := personaldir.Open(space, p.uid)
	if err != nil {
		return err
	}
	defer private.Close()
	return p.sealer.Seal(private, id).Write(ownCatalogsFile, raw)
}
