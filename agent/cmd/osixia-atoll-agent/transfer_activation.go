package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/secretcode"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The option « exporter avec un code d’activation » of an export
// (ARCHITECTURE.md 8.6, 6.0.1): an activation code drawn by person, given
// once to the administrator, the folder holding only its print; what is
// hers but her policy is sealed under it, as the data of an import wait
// (transfer_pending.go), whatever protects the export. Whatever takes the
// export, an import or the first start from an organisation file, she
// starts by typing it: her sealed part becomes her data waiting, as it is,
// the code typed opening it; no other code is drawn for her.

var errActivationExport = errors.New("Le code d’activation va avec un export sur une clé qui reprend des personnes, pas avec un modèle.")

// activationExportAllowed: an export to a key with people, whatever its
// protection; not a model nor a duplication on this computer, each import
// of which draws its own code.
func activationExportAllowed(r *agentv1.Request, local bool) error {
	if local || r.Transfer.Purpose != "restore" || len(r.Transfer.People) == 0 {
		return errActivationExport
	}
	return nil
}

// sealedWriter writes the streams of a person under the names drawn from
// the code of her part, and keeps them.
type sealedWriter struct {
	w       exportWriter
	content string
	streams []policybundle.SealedStream
}

func (w *sealedWriter) Dir() string { return w.w.Dir() }

func (w *sealedWriter) Write(ctx context.Context, name string, r io.Reader, size int64) error {
	print, ok := strings.CutSuffix(name, ".stream")
	if !ok || !policy.ValidFilePrint(print) {
		return errors.New("Un fichier de cet export n’est pas valide.")
	}
	sealed := policybundle.SealedName(w.content, print)
	if err := w.w.Write(ctx, sealed+policybundle.SealedExt, r, size); err != nil {
		return err
	}
	w.streams = append(w.streams, policybundle.SealedStream{Name: sealed, Size: size})
	return nil
}

// captureSealedPerson captures the person i of a, as capturePerson, her
// part sealed under a code of its own, itself sealed under her activation
// code, drawn here and given back, never written nor kept. Her part is a
// manifest of its own, as the import makes of her data waiting; nothing of
// hers but her policy and her islets stays in that of a. Its caller holds
// mu.
func (t *policyTransfer) captureSealedPerson(ctx context.Context, a *policybundle.Archive, i int, source exportSpace, writer exportWriter, omitted *referenceOmissions, transfer string) (*agentv1.TransferActivation, error) {
	p := &a.People[i]
	content, err := secretcode.New()
	if err != nil {
		return nil, err
	}
	sealer, err := policybundle.NewSealer(content, true)
	if err != nil {
		return nil, err
	}
	streams := &sealedWriter{w: writer, content: content}
	if err := t.capturePerson(ctx, p, source, sealer, streams, map[string]bool{}, a.BaseState, omitted, transfer); err != nil {
		return nil, err
	}
	return sealPerson(ctx, a, i, content, sealer, streams.streams, writer)
}

// sealPerson writes the manifest of the part of the person i of a, her
// streams written under the code content by sealer, then draws her
// activation code and leaves in a only what is not hers alone.
func sealPerson(ctx context.Context, a *policybundle.Archive, i int, content string, sealer *policybundle.Bundle, streams []policybundle.SealedStream, writer exportWriter) (*agentv1.TransferActivation, error) {
	p := &a.People[i]
	images, err := personalImportImages(*p, a.Images)
	if err != nil {
		return nil, err
	}
	header, err := sealer.Manifest(policybundle.Archive{Purpose: "restore", BaseState: a.BaseState, People: []policybundle.Person{*p}, Images: images})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(header)
	name := hex.EncodeToString(sum[:])
	if err := writer.Write(ctx, name+policybundle.PersonExt, bytes.NewReader(header), int64(len(header))); err != nil {
		return nil, err
	}
	code, err := newRecoveryCode()
	if err != nil {
		return nil, err
	}
	aead, err := activationAEAD(p.Key, code)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	fingerprint := sha256.Sum256([]byte(code))
	activation := &policybundle.Activation{Code: fingerprint[:], Nonce: nonce, Wrapped: aead.Seal(nil, nonce, []byte(content), []byte(p.Key)), Header: name, Streams: streams}
	p.Files, p.Agent, p.Catalogs, p.SourceLayers, p.Settings = nil, nil, nil, nil, false
	p.Secrets = slices.DeleteFunc(slices.Clone(p.Secrets), func(key string) bool { return !policybundle.PolicySecret(key) })
	p.Activation = activation
	return &agentv1.TransferActivation{Person: p.Key, Name: p.Name, Code: code}, nil
}

// adoptSealedPerson makes the sealed part of person, read in folder of
// the key, the data waiting for id, as it is: neither opened nor sealed
// again, its code unknown here. She is let in by her activation code alone,
// its print the one of the export.
func (t *policyTransfer) adoptSealedPerson(ctx context.Context, id string, person policybundle.Person, usb keyFiles, bus, folder string) error {
	if err := t.pending.Adopt(ctx, id, person, usb, bus, folder); err != nil {
		return err
	}
	return t.admitted.SetActivationPrint(id, person.Activation.Code)
}

// Adopt copies the sealed part of person in folder of the key as the data
// waiting for id, bound to her key in the export until her code opens it
// (settle). As Prepare, nothing is in clear on the disk.
func (p *pendingImports) Adopt(ctx context.Context, id string, person policybundle.Person, usb keyFiles, bus, folder string) error {
	v := person.Activation
	header, err := readWhole(ctx, usb, bus, folder+"/"+v.Header+policybundle.PersonExt, policybundle.MaxFile)
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(header); hex.EncodeToString(sum[:]) != v.Header {
		return errors.New("Les données d’une personne de cet export ne sont pas celles qu’il désigne.")
	}
	prepared, err := os.MkdirTemp(p.dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(prepared)
	for _, s := range v.Streams {
		if err := copySealedStream(ctx, filepath.Join(prepared, s.Name+policybundle.SealedExt), usb, bus, folder+"/"+s.Name+policybundle.SealedExt, s.Size); err != nil {
			return err
		}
	}
	if err := writeAtomic(filepath.Join(prepared, policybundle.FileName), header); err != nil {
		return err
	}
	ticket := pendingTicket{Fingerprint: v.Code, Nonce: v.Nonce, Wrapped: v.Wrapped, Bound: person.Key}
	raw, err := json.Marshal(ticket)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(prepared, "activation.json"), raw); err != nil {
		return err
	}
	if err := os.Rename(prepared, filepath.Join(p.dir, id)); err != nil {
		return err
	}
	if err := syncTransferDirectory(p.dir); err != nil {
		return err
	}
	p.mu.Lock()
	p.entries[id] = &pendingImport{ticket: ticket}
	p.publish()
	p.mu.Unlock()
	return nil
}

// errEnrolledData refuses for good data of a person the MDM gives.
var errEnrolledData = errors.New("Les données d’une personne de cette inscription ne sont pas valides.")

// AdoptEnrolled makes the secrets the MDM gives id at the enrollment of the
// computer (enrollment.go), sealed under her activation code whose print is
// given, her data waiting, as Adopt makes the sealed part of a person of an
// export: her manifest, without streams, and its envelope bound to id,
// neither opened nor sealed again, until her code settles them. Their form
// was checked with the response (contracts/enrollment), their content is
// when her code opens them. Done before she is added, and again after a
// cut: data already waiting for id are kept; a quarantined copy for id, an
// application cut before she was added, is replaced.
func (p *pendingImports) AdoptEnrolled(id string, print []byte, manifest, nonce, wrapped []byte) error {
	ticket := pendingTicket{Fingerprint: slices.Clone(print), Nonce: slices.Clone(nonce), Wrapped: slices.Clone(wrapped), Bound: id}
	if !validPersonID(id) || len(ticket.Fingerprint) != sha256.Size || len(ticket.Nonce) != 12 || len(ticket.Wrapped) != secretcode.Length+16 || len(manifest) == 0 || len(manifest) > policybundle.MaxFile {
		return errEnrolledData
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.entries[id] != nil {
		return nil
	}
	orphan := filepath.Join(p.dir, ".orphan-"+id)
	if _, err := os.Lstat(orphan); err == nil {
		if err := os.RemoveAll(orphan); err != nil {
			return err
		}
		p.quarantined.Add(-1)
	}
	prepared, err := os.MkdirTemp(p.dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(prepared)
	if err := writeAtomic(filepath.Join(prepared, policybundle.FileName), manifest); err != nil {
		return err
	}
	raw, err := json.Marshal(ticket)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(prepared, "activation.json"), raw); err != nil {
		return err
	}
	if err := os.Rename(prepared, filepath.Join(p.dir, id)); err != nil {
		return err
	}
	if err := syncTransferDirectory(p.dir); err != nil {
		return err
	}
	p.entries[id] = &pendingImport{ticket: ticket}
	p.publish()
	return nil
}

// eraseEnrolled erases the data AdoptEnrolled prepared for people not kept,
// quarantined or not: those of an addition cut whose record is lost
// (mdm_addition.go). They alone are bound to the identifier of the person
// here; an import, whose data an administrator may repair, is bound to the
// key of its export, or to none.
func (p *pendingImports) eraseEnrolled(ctx context.Context, kept func(id string) bool) error {
	list, err := os.ReadDir(p.dir)
	if err != nil {
		return err
	}
	for _, e := range list {
		id := strings.TrimPrefix(e.Name(), ".orphan-")
		if !e.IsDir() || !validPersonID(id) || kept(id) {
			continue
		}
		if entry, err := readPendingImport(filepath.Join(p.dir, e.Name())); err != nil || entry.ticket.Bound != id {
			continue
		}
		if err := p.Erase(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// copySealedStream copies the file of the key at name, of size bytes
// exactly, to path.
func copySealedStream(ctx context.Context, path string, usb keyFiles, bus, name string, size int64) error {
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	n, err := io.Copy(out, contextReader{ctx: ctx, r: &keyReader{usb: usb, bus: bus, file: name, remaining: size + 1}})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("Un fichier de cet export manque sur la clé.")
	}
	if n != size {
		return errors.New("Un fichier de cet export n’est pas celui qu’il désigne.")
	}
	return out.Sync()
}

// Sealed tells whether the data waiting for id are still the sealed part
// of an export, that only her activation code opens.
func (p *pendingImports) Sealed(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[id]
	return e != nil && e.ticket.Bound != ""
}

// settle makes the sealed part adopted for id, its activation code code
// right, data waiting as Prepare makes them: its streams under their
// prints, its manifest and its envelope bound to id, the envelope of the
// administrator recovery added if there is one. Done again whole if
// interrupted. p.mu held.
func (p *pendingImports) settle(id, code string, e *pendingImport) error {
	bound := e.ticket.Bound
	aead, err := activationAEAD(bound, code)
	if err != nil {
		return err
	}
	content, err := aead.Open(nil, e.ticket.Nonce, e.ticket.Wrapped, []byte(bound))
	if err != nil {
		return errors.New("Les données à reprendre ne peuvent pas être ouvertes.")
	}
	defer clear(content)
	dir := filepath.Join(p.dir, id)
	header, err := readSmall(filepath.Join(dir, policybundle.FileName), policybundle.MaxFile)
	if err != nil {
		return err
	}
	opened, err := policybundle.Open(header, string(content))
	if err != nil {
		return err
	}
	if len(opened.Archive.People) != 1 || opened.Archive.People[0].Key != bound && opened.Archive.People[0].Key != id {
		return errors.New("Ces données ne sont pas celles de cette personne.")
	}
	prints := map[string]string{}
	for _, f := range opened.Archive.People[0].Files {
		prints[policybundle.SealedName(string(content), f.Print)] = f.Print
	}
	list, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range list {
		name, ok := strings.CutSuffix(entry.Name(), policybundle.SealedExt)
		if !ok {
			continue
		}
		if print, ok := prints[name]; ok {
			err = os.Rename(filepath.Join(dir, entry.Name()), filepath.Join(dir, print+".stream"))
		} else {
			err = os.Remove(filepath.Join(dir, entry.Name()))
		}
		if err != nil {
			return err
		}
	}
	for _, print := range prints {
		if _, err := os.Lstat(filepath.Join(dir, print+".stream")); err != nil {
			return errors.New("Les données à reprendre sont incomplètes.")
		}
	}
	a := opened.Archive
	a.People = slices.Clone(a.People)
	a.People[0].Key = id
	next, err := opened.Manifest(a)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, policybundle.FileName), next); err != nil {
		return err
	}
	ticket, err := p.ticket(id, code, string(content))
	if err != nil {
		return err
	}
	raw, err := json.Marshal(ticket)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, "activation.json"), raw); err != nil {
		return err
	}
	if err := syncTransferDirectory(dir); err != nil {
		return err
	}
	e.ticket = ticket
	return nil
}

// validExportKey tells a key of a person in an export, as
// policybundle.Archive checks it.
func validExportKey(key string) bool {
	return len(key) > 0 && len(key) <= 32 && !strings.ContainsFunc(key, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') })
}
