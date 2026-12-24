package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/osixia/atoll/agent/internal/retained"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
)

var errPersonOpen = errors.New("Cette personne est ouverte en ce moment. Redémarrez l’ordinateur et choisissez une autre personne avant de la supprimer.")

// personLeft tells a person removed whose data are not all erased yet.
const personLeft = "Cette personne ne peut plus ouvrir cet ordinateur. L’effacement de ses données reprendra au prochain démarrage."

var errRemovedFull = errors.New("La liste des personnes supprimées est pleine. Contactez l’assistance.")

// wasRemoved is called with p.mu held. Tombstones prevent an interrupted import
// repair from reintroducing a deliberately removed local identity.
func (p *persons) wasRemoved(id string) bool { _, ok := p.f.Removed[id]; return ok }
func (p *persons) WasRemoved(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.wasRemoved(id)
}

func (p *persons) markRemoved(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if id == p.Current() {
		return errPersonOpen
	}
	if !validPersonID(id) {
		return errPersonUnknown
	}
	if p.wasRemoved(id) {
		return agentipc.Explain("person removed", agentipc.NotSaved, syncTransferDirectory(filepath.Dir(p.path)))
	}
	if p.find(id) == nil {
		return errPersonUnknown
	}
	if len(p.f.People) <= 1 {
		return errors.New("Conservez au moins une personne sur cet ordinateur.")
	}
	if len(p.f.Removed) >= 1024 {
		return errRemovedFull
	}
	old, e := p.f.People, p.find(id)
	p.f.People = slices.DeleteFunc(slices.Clone(old), func(e *personEntry) bool { return e.ID == id })
	p.recordRemoved(e)
	if err := p.save(); err != nil {
		p.f.People = old
		delete(p.f.Removed, id)
		delete(p.f.RemovedAccounts, id)
		delete(p.f.RemovedLinuxAccounts, id)
		return err
	}
	return agentipc.Explain("person removed", agentipc.NotSaved, syncTransferDirectory(filepath.Dir(p.path)))
}

// recordRemoved keeps that e was removed and what of hers is to clean, with
// p.mu held; the caller saves.
func (p *persons) recordRemoved(e *personEntry) {
	if p.f.Removed == nil {
		p.f.Removed = map[string]bool{}
	}
	p.f.Removed[e.ID] = true
	if e.UID != 0 {
		if p.f.RemovedAccounts == nil {
			p.f.RemovedAccounts = map[string]int{}
		}
		p.f.RemovedAccounts[e.ID] = e.UID
	}
	if e.LinuxAccount != 0 {
		if p.f.RemovedLinuxAccounts == nil {
			p.f.RemovedLinuxAccounts = map[string]int{}
		}
		p.f.RemovedLinuxAccounts[e.ID] = e.LinuxAccount
	}
}

func (p *persons) pendingRemovals() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var ids []string
	for id, pending := range p.f.Removed {
		if pending {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// removedAccount is the account of id, removed and not cleaned yet; 0 for
// none.
func (p *persons) removedAccount(id string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.f.RemovedAccounts[id]
}

// removedLinuxAccount is the account of the Linux of id, removed in an
// added session and not cleaned yet; 0 for none.
func (p *persons) removedLinuxAccount(id string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.f.RemovedLinuxAccounts[id]
}

func (p *persons) completeRemoval(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.wasRemoved(id) {
		return errPersonUnknown
	}
	p.f.Removed[id] = false
	uid, account := p.f.RemovedAccounts[id]
	linux, linuxAccount := p.f.RemovedLinuxAccounts[id]
	delete(p.f.RemovedAccounts, id)
	delete(p.f.RemovedLinuxAccounts, id)
	if err := p.save(); err != nil {
		p.f.Removed[id] = true
		if account {
			p.f.RemovedAccounts[id] = uid
		}
		if linuxAccount {
			p.f.RemovedLinuxAccounts[id] = linux
		}
		return err
	}
	return syncTransferDirectory(filepath.Dir(p.path))
}

// personDeletion shares the import lock: no copy, repair or publication can
// race a removal. Every cleanup step is idempotent, recorded as pending first.
type personDeletion struct {
	transfers *policyTransfer
	retained  *retained.Store
}

func (d *personDeletion) Remove(ctx context.Context, id string) error {
	t := d.transfers
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.people.markRemoved(id); err != nil {
		return err
	}
	if err := d.clean(ctx, id); err != nil {
		return agentipc.Explain("person "+id+" not cleaned", personLeft, err)
	}
	return nil
}
func (d *personDeletion) Resume(ctx context.Context) error {
	t := d.transfers
	t.mu.Lock()
	defer t.mu.Unlock()
	ids := t.people.pendingRemovals()
	if len(ids) == 0 {
		return nil
	}
	// A replacement at startup may have renamed the registry without
	// syncing it. Never erase the previous people's data until it lasts.
	if err := syncDirectory(filepath.Dir(t.people.path)); err != nil {
		return err
	}
	var failures []error
	for _, id := range ids {
		if err := d.clean(ctx, id); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", id, err))
		}
	}
	return errors.Join(failures...)
}
func (d *personDeletion) clean(ctx context.Context, id string) error {
	t := d.transfers
	if !t.people.WasRemoved(id) || id == t.people.Current() {
		return errPersonOpen
	}
	// Admission, TPM and FIDO material are revoked before deleting any data.
	if err := t.admitted.Forget(id); err != nil {
		return err
	}
	if err := t.vaults.pins.Forget(id); err != nil {
		return err
	}
	if err := t.vaults.keys.Forget(id); err != nil {
		return err
	}
	for _, device := range d.retained.Of(id) {
		if _, err := d.retained.Forget(device.Kind, device.ID, id); err != nil {
			return err
		}
	}
	if t.vaults.tries != nil {
		if err := t.vaults.tries.Forget(id); err != nil {
			return err
		}
	}
	if t.pending != nil {
		if err := t.pending.Erase(ctx, id); err != nil {
			return err
		}
	}
	// The service constructs fixed paths itself, and refuses busy mounts.
	// In an added session, the space in clear of the person is under the
	// account of the Linux kept with her (people/<uid>/<person>), another
	// than the one served for a person of another account; the account
	// itself stays, the Linux's. On our ISO, under her own account, not the
	// one served, another person's (ARCHITECTURE.md 2.1).
	uid := t.vaults.account()
	if linux := t.people.removedLinuxAccount(id); linux != 0 {
		uid = uint32(linux)
	} else if own := t.people.removedAccount(id); own != 0 {
		uid = uint32(own)
	}
	response, err := t.vaults.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_ERASE_PERSON, Uid: uid, Person: id})
	if err != nil {
		return err
	}
	if response.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		return errVaultBusy
	}
	// Left open by a power cut, never opened since: its closing is told.
	t.vaults.marks.follow(id, false, "")
	// Her vault and her data waiting gone, a former key of the
	// administrator only they were sealed for goes (ARCHITECTURE.md 12.10).
	if t.recovery != nil {
		t.recovery.forget(ctx)
	}
	// On our ISO, the account of the person and its directory, home
	// included (ARCHITECTURE.md 2.1); its number is never given again.
	if uid := t.people.removedAccount(id); uid != 0 {
		response, err := t.vaults.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_REMOVE_ACCOUNT_DIRECTORY, Uid: uint32(uid), Person: id})
		if err != nil {
			return err
		}
		if response.Outcome != vaultv1.Outcome_OUTCOME_DONE {
			return errVaultBusy
		}
		if err := removePersonAccount(id, uid); err != nil {
			return err
		}
	}
	if t.islets != nil {
		if err := t.islets.removePerson(ctx, id); err != nil {
			return err
		}
	}
	if err := t.store.Remove(id); err != nil {
		return err
	}
	if t.sealer != nil {
		if err := t.sealer.ForgetPerson(id); err != nil {
			return err
		}
	}
	return t.people.completeRemoval(id)
}
