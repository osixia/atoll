package main

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/contracts/agentipc"
	contract "github.com/osixia/atoll/contracts/enrollment"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/policy"
)

// The folder the MDM prepared for this computer (ARCHITECTURE.md 8.6, « Avec
// le MDM, hors ligne »; contracts/enrollment, ReadFolder), imported as any
// other, under the same rules: read, then applied. Its documents are
// installed as those of an exchange (policystore.Store.ReceiveMDM), all or
// none, never older than those in force: nothing in it is chosen, and
// giving it again changes nothing.

const (
	folderOlder   = "Ce dossier est plus ancien que les réglages de cet ordinateur. Demandez-en un autre à votre organisation."
	folderDamaged = "Ce dossier est abîmé ou incomplet. Demandez-en un autre à votre organisation."
)

// errFolderUnmanaged refuses it on a computer no MDM manages.
var errFolderUnmanaged = errors.New("Ce dossier vient d’une organisation qui ne gère pas cet ordinateur.")

// folderRefusal says simply why a folder of the MDM is refused.
func folderRefusal(err error) error {
	message := "Ce dossier n’a pas pu être appliqué. Réessayez."
	for _, r := range []struct {
		cause   error
		message string
	}{
		{contract.ErrOtherComputer, "Ce dossier a été préparé pour un autre ordinateur."},
		{orgca.ErrUnknownAuthority, "Ce dossier ne vient pas de votre organisation."},
		{orgca.ErrRevoked, "Votre organisation n’accepte plus ce dossier. Demandez-lui-en un autre."},
		{orgca.ErrExpired, "Ce dossier n’est plus valable, ou la date de cet ordinateur est fausse. Vérifiez la date, puis demandez un autre dossier à votre organisation."},
		{policystore.ErrMDMOlder, folderOlder},
		{policystore.ErrMDMConflict, "Ce dossier ne va pas avec des réglages faits sur cet ordinateur. Prévenez votre organisation."},
		{contract.ErrInvalid, folderDamaged},
		{policystore.ErrMDMInvalid, folderDamaged},
	} {
		if errors.Is(err, r.cause) {
			message = r.message
			break
		}
	}
	return agentipc.Explain("folder of the MDM", message, err)
}

// importMDMFolder reads data, the file of a folder of the MDM, dir its
// folder on the key bus, or applies it once read. The caller holds mu.
func (t *policyTransfer) importMDMFolder(ctx context.Context, r *agentv1.Request, usb keyFiles, dir string, data []byte) (string, *agentv1.TransferSelection, error) {
	anchor, lists, managed := t.store.MDMTrust()
	if !managed || t.readFolder == nil {
		return "", nil, errFolderUnmanaged
	}
	folder, err := t.readFolder(data, anchor, lists, t.now())
	if err != nil {
		return "", nil, folderRefusal(err)
	}
	// Its files are not here yet.
	if err := t.store.CheckMDM(folder.Documents, folder.Lists, t.now()); err != nil && !errors.Is(err, policystore.ErrMissing) {
		return "", nil, folderRefusal(err)
	}
	preview := t.folderSummary(folder)
	digest := sha256.Sum256(data)
	if !r.Transfer.GetApply() {
		preview.OperationId, err = t.notePreview(digest)
		return "", preview, err
	}
	if err := t.previewed(r.Transfer.OperationId, digest); err != nil {
		return "", nil, err
	}
	preview.OperationId = r.Transfer.OperationId
	release := t.store.PinFiles(folder.Files)
	defer release()
	if err := t.takeFiles(ctx, usb, r.UsbFile.BusId, dir, folder.Files, folder.OpenFile); err != nil {
		return "", preview, err
	}
	// The MDM may have forbidden it meanwhile.
	if !t.store.Computer().ImportAllowed() {
		return "", preview, t.forbidden(errImportForbidden, "import", "L’import est interdit")
	}
	if err := t.publishTransfer(ctx); err != nil {
		return "", preview, err
	}
	changed, _, err := t.store.ReceiveMDM(policystore.MDMReceived{Documents: folder.Documents, Lists: folder.Lists, Now: t.now()})
	if changed && t.changed != nil {
		t.changed()
	}
	if (changed || err == nil) && t.folderAccepted != nil {
		t.folderAccepted(folder.Documents, folder.Lists, changed)
	}
	if err != nil {
		return "", preview, folderRefusal(err)
	}
	if !changed {
		return "Cet ordinateur a déjà ces réglages.", preview, nil
	}
	return "Réglages de votre organisation appliqués.", preview, nil
}

// folderSummary tells what folder brings, the people of this computer by
// their name; another, whom it does not have, is left out.
func (t *policyTransfer) folderSummary(folder *contract.Folder) *agentv1.TransferSelection {
	s := &agentv1.TransferSelection{Purpose: "restore", BaseState: true, FromMdm: true}
	names := map[string]string{}
	if t.people != nil {
		for _, p := range t.people.List() {
			names[p.Id] = p.Name
		}
	}
	for _, d := range folder.Checked {
		switch d.Kind {
		case policy.MDMOrganization:
			s.Organization = true
		case policy.MDMComputer:
			s.Computer = true
		case policy.MDMPerson:
			if name, ok := names[d.Person]; ok {
				s.People = append(s.People, &agentv1.TransferPerson{Key: d.Person, Name: name, Policy: true})
			}
		}
	}
	return s
}
