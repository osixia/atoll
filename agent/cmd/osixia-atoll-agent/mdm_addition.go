package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/safedelete"
	contract "github.com/osixia/atoll/contracts/enrollment"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/strictjson"
)

// A person the MDM adds to a computer of our ISO already enrolled
// (ARCHITECTURE.md 8.2, « Personne ajoutée par le MDM »), by a signed
// document (contracts/enrollment, ReadPersonAddition). It is checked whole,
// then accepted, written to a record of its own: from then on, she is made
// as at the enrollment (enrolledPeople.add), her policy first, and after a
// cut the next start ends it, before anyone is served. She exists, and is
// offered at the start screen, only once her policy, the print of her
// activation code and her secrets are there. Nothing of it is reachable by
// the local API: the MDM client calls Receive.

// additionName is the record of the addition accepted and not ended, of
// root alone (0600), as her policy will be: it carries her policy in
// clear, with the passwords of the Wi-Fi the organization gives in it; her
// own secrets are sealed under her activation code. It goes at the end.
const additionName = "person-addition.json"

// maxAdditionRecord bounds it: the document in base64, and the rest.
const maxAdditionRecord = contract.MaxPersonAddition/3*4 + 1<<10

var (
	errAdditionSession = errors.New("personne du MDM refusée : en session ajoutée, chaque compte du Linux est sa personne")
	errAdditionKnown   = errors.New("personne du MDM refusée : son identifiant est celui d’une personne de cet ordinateur")
	errAdditionRemoved = errors.New("personne du MDM refusée : son identifiant est celui d’une personne supprimée de cet ordinateur")
)

type additionRecord struct {
	Person   string `json:"person"`
	Document []byte `json:"document"`
	// Accepted is when it was checked, in Unix seconds: a certificate that
	// expires meanwhile does not stop an addition cut.
	Accepted int64 `json:"accepted"`
}

type personAdditions struct {
	enrolledPeople
	policies *policystore.Store
	// path is that of the record.
	path string
	// lock is that of the imports, the duplications and the removals
	// (policyTransfer.mu): none runs meanwhile. nil at the start, before
	// they can.
	lock sync.Locker
	// changed is told when a person was added; nil for nothing.
	changed func()
}

// Receive adds the person of raw, a document from the MDM, untrusted, at
// now, the clock of the computer. The MDM client calls it once the
// enrollment is applied, after receiveMDM:
// the document is checked against the revocation lists kept, those that
// came with it included. It reports whether she was added: the same
// document again adds nothing. Refused before anything is written: a
// document that does not check whole or is for another computer, a policy
// not newer than the one the MDM gave for her (policystore.ErrMDMOlder), a
// person here, added by anyone, or removed, a computer without a
// place or an account number left. Once it is accepted, a failure that may
// pass (the disk) leaves it to be ended by the next call or start, before
// any other; a refusal for good drops it, said, and holds back no other.
func (a *personAdditions) Receive(ctx context.Context, raw []byte, now time.Time) (bool, error) {
	if !a.iso {
		return false, errAdditionSession
	}
	if a.lock != nil {
		if err := lockWithin(ctx, a.lock); err != nil {
			return false, err
		}
		defer a.lock.Unlock()
	}
	anchor, lists, managed := a.policies.MDMTrust()
	if !managed {
		return false, policystore.ErrNotManaged
	}
	d, err := contract.ReadPersonAddition(raw, anchor, orgca.At{Now: now, Lists: lists})
	if err != nil {
		return false, err
	}
	if a.people.AddedBy(d.Person.ID, d.Digest[:]) {
		return false, nil
	}
	// One accepted before ends first, or is dropped; it may be this one.
	if _, err := a.finish(ctx); err != nil {
		return false, err
	}
	if a.people.AddedBy(d.Person.ID, d.Digest[:]) {
		return true, nil
	}
	if err := a.policies.CheckMDM([][]byte{d.Policy}, nil, now); err != nil {
		return false, err
	}
	record, err := json.Marshal(additionRecord{Person: d.Person.ID, Document: raw, Accepted: now.Unix()})
	if err != nil {
		return false, err
	}
	if err := a.people.Expect(d.Person.ID); err != nil {
		return false, err
	}
	if err := writePending(a.path, record); err != nil {
		// Not accepted: a record written but not known to last goes.
		if removeErr := removeSynced(a.path); removeErr != nil {
			return false, errors.Join(err, removeErr)
		}
		a.people.Unexpect()
		return false, err
	}
	dropped, err := a.finish(ctx)
	if err := errors.Join(dropped, err); err != nil {
		return false, err
	}
	return a.people.AddedBy(d.Person.ID, d.Digest[:]), nil
}

// lockWithin takes l, unless ctx ends first: an import holds it as long as
// its key is read.
func lockWithin(ctx context.Context, l sync.Locker) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	taken := make(chan struct{})
	go func() {
		l.Lock()
		select {
		case taken <- struct{}{}:
		case <-ctx.Done():
			// No one waits any more.
			l.Unlock()
		}
	}()
	select {
	case <-taken:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Resume ends, at the start of osixia-atoll-agent, an addition a cut
// interrupted. Without one, it does nothing.
func (a *personAdditions) Resume(ctx context.Context) error {
	if !a.iso {
		return nil
	}
	_, err := a.finish(ctx)
	return err
}

// refusedForGood are the refusals of a person that trying again would only
// meet again, never a failure of the disk.
var refusedForGood = []error{errPersonUnknown, errPersonName, errPersonsFull, errNoAccountLeft, errEnrolledData}

func isRefusedForGood(err error) bool {
	return slices.ContainsFunc(refusedForGood, func(refusal error) bool { return errors.Is(err, refusal) })
}

// finish ends the addition accepted, if any: each step again changes
// nothing, and the record goes once the person lasts. dropped says why she
// is not added and never will be by this document, nothing of her kept;
// err, what failed and may pass, the record kept.
func (a *personAdditions) finish(ctx context.Context) (dropped, err error) {
	info, err := os.Lstat(a.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// Written whole by osixia-atoll-agent alone: anything else there is
	// damaged, a link never followed.
	if !info.Mode().IsRegular() || info.Size() > maxAdditionRecord {
		return nil, a.dropDamaged(ctx)
	}
	data, err := readSmall(a.path, maxAdditionRecord)
	if err != nil {
		return nil, err
	}
	var record additionRecord
	if err := strictjson.Unmarshal(data, &record); err != nil || !validPersonID(record.Person) {
		return nil, a.dropDamaged(ctx)
	}
	// The name in the record is not signed. Check it before letting it
	// select anything to erase, or treating the addition as already done.
	anchor, lists, managed := a.policies.MDMTrust()
	if !managed {
		return policystore.ErrNotManaged, a.dropDamaged(ctx)
	}
	accepted := time.Unix(record.Accepted, 0)
	d, err := contract.ReadPersonAddition(record.Document, anchor, orgca.At{Now: accepted, Lists: lists})
	if err != nil {
		return err, a.dropDamaged(ctx)
	}
	if d.Person.ID != record.Person {
		return contract.ErrInvalid, a.dropDamaged(ctx)
	}
	switch err := a.people.Expect(record.Person); {
	case errors.Is(err, errAdditionKnown), errors.Is(err, errAdditionRemoved):
		// Added before the cut, removed since or not: nothing of hers is
		// touched again.
		return nil, a.end()
	case err != nil:
		return a.drop(ctx, record.Person, err)
	}
	// A newer policy came meanwhile: it stays. One this computer refuses
	// with what it has since is refused for good; past this check, only the
	// disk makes the installation fail.
	switch err := a.policies.CheckMDM([][]byte{d.Policy}, nil, accepted); {
	case errors.Is(err, policystore.ErrMDMOlder):
	case errors.Is(err, policystore.ErrMissing):
		// A file of the organization, not hers.
		return nil, err
	case err != nil:
		return a.drop(ctx, record.Person, fmt.Errorf("policy: %w", err))
	default:
		if _, err := a.documents.InstallMDM(anchor, [][]byte{d.Policy}, nil, accepted); err != nil {
			return nil, fmt.Errorf("policy of the person %s: %w", record.Person, err)
		}
	}
	if err := a.add(d.Person, d.Digest[:]); isRefusedForGood(err) {
		return a.drop(ctx, record.Person, err)
	} else if err != nil {
		return nil, err
	}
	// The record outlives what it makes again.
	for _, path := range []string{a.admitted.path, a.people.path} {
		if err := syncTransferDirectory(filepath.Dir(path)); err != nil {
			return nil, err
		}
	}
	if err := a.end(); err != nil {
		return nil, err
	}
	log.Printf("person %s added by the MDM, revision %d", d.Person.ID, d.Revision)
	if a.changed != nil {
		a.changed()
	}
	return nil, nil
}

// drop gives up the addition of person, not here, refused for good by why:
// what was prepared for her goes, then the record. Her policy, if it was
// installed, holds no one, until the MDM gives another. A failure keeps the
// record, to drop her again.
func (a *personAdditions) drop(ctx context.Context, person string, why error) (dropped, err error) {
	log.Printf("person %s added by the MDM: dropped: %v", person, why)
	if err := a.admitted.Forget(person); err != nil {
		return nil, err
	}
	if err := a.pending.Erase(ctx, person); err != nil {
		return nil, err
	}
	if err := a.end(); err != nil {
		return nil, err
	}
	return why, nil
}

// dropDamaged gives up the addition of a record that no longer says whose:
// what was prepared for someone neither here nor removed goes with it.
func (a *personAdditions) dropDamaged(ctx context.Context) error {
	log.Print("person added by the MDM: record not valid, dropped")
	kept := func(id string) bool { return a.people.Known(id) || a.people.WasRemoved(id) }
	if err := a.pending.eraseEnrolled(ctx, kept); err != nil {
		return err
	}
	if err := a.admitted.forgetWaiting(kept); err != nil {
		return err
	}
	// It may be a directory.
	if err := safedelete.Remove(ctx, filepath.Dir(a.path), filepath.Base(a.path)); err != nil {
		return err
	}
	return a.end()
}

// end drops the record, then the place kept.
func (a *personAdditions) end() error {
	if err := removeSynced(a.path); err != nil {
		return err
	}
	a.people.Unexpect()
	return nil
}
