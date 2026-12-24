package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"path/filepath"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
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
// root alone; nothing in it is a secret in clear.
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
// now, the clock of the computer. The MDM client calls it after receiveMDM:
// the document is checked against the revocation lists kept, those that
// came with it included. It reports whether she was added: the same
// document again adds nothing. Refused before anything is written: a
// document that does not check whole or is for another computer, a policy
// not newer than the one the MDM gave for her (policystore.ErrMDMOlder), a
// person here, added by anyone, or removed, a computer full. Another error
// once it is accepted leaves it to be ended by the next call or start.
func (a *personAdditions) Receive(ctx context.Context, raw []byte, now time.Time) (bool, error) {
	if !a.iso {
		return false, errAdditionSession
	}
	if a.lock != nil {
		a.lock.Lock()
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
	// One accepted before ends first; it may be this one.
	if err := a.finish(ctx); err != nil {
		return false, err
	}
	if a.people.AddedBy(d.Person.ID, d.Digest[:]) {
		return true, nil
	}
	if err := a.policies.CheckMDM([][]byte{d.Policy}, now); err != nil {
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
	if err := a.finish(ctx); err != nil {
		return false, err
	}
	return a.people.AddedBy(d.Person.ID, d.Digest[:]), nil
}

// Resume ends, at the start of osixia-atoll-agent, an addition a cut
// interrupted. Without one, it does nothing.
func (a *personAdditions) Resume(ctx context.Context) error {
	if !a.iso {
		return nil
	}
	return a.finish(ctx)
}

// finish ends the addition accepted, if any: each step again changes
// nothing, and the record goes once the person lasts.
func (a *personAdditions) finish(ctx context.Context) error {
	data, err := readSmall(a.path, maxAdditionRecord)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var record additionRecord
	if err := strictjson.Unmarshal(data, &record); err != nil || !validPersonID(record.Person) {
		// Written whole by osixia-atoll-agent alone: damaged, it names
		// no one. What it may have prepared lets no one in.
		log.Print("person added by the MDM: record not valid, dropped")
		return a.end()
	}
	if a.people.Known(record.Person) || a.people.WasRemoved(record.Person) {
		// Added before the cut, removed since or not: nothing of hers is
		// touched again.
		return a.end()
	}
	if err := a.people.Expect(record.Person); err != nil {
		return err
	}
	anchor, lists, managed := a.policies.MDMTrust()
	if !managed {
		return policystore.ErrNotManaged
	}
	accepted := time.Unix(record.Accepted, 0)
	d, err := contract.ReadPersonAddition(record.Document, anchor, orgca.At{Now: accepted, Lists: lists})
	if err != nil || d.Person.ID != record.Person {
		// Its key revoked, or its CA replaced, since it was accepted: not
		// added. Her policy, if it was installed, holds no one, until the
		// MDM gives another.
		log.Printf("person %s added by the MDM: no longer valid, dropped: %v", record.Person, err)
		if err := a.admitted.Forget(record.Person); err != nil {
			return err
		}
		if err := a.pending.Erase(ctx, record.Person); err != nil {
			return err
		}
		return a.end()
	}
	// A newer policy came meanwhile: it stays.
	if _, err := a.documents.InstallMDM(anchor, [][]byte{d.Policy}, nil, accepted); err != nil && !errors.Is(err, policystore.ErrMDMOlder) {
		return fmt.Errorf("policy of the person %s: %w", record.Person, err)
	}
	if err := a.add(d.Person, d.Digest[:]); err != nil {
		return err
	}
	// The record outlives what it makes again.
	for _, path := range []string{a.admitted.path, a.people.path} {
		if err := syncTransferDirectory(filepath.Dir(path)); err != nil {
			return err
		}
	}
	if err := a.end(); err != nil {
		return err
	}
	log.Printf("person %s added by the MDM, revision %d", d.Person.ID, d.Revision)
	if a.changed != nil {
		a.changed()
	}
	return nil
}

// end drops the record, then the place kept.
func (a *personAdditions) end() error {
	if err := removeSynced(a.path); err != nil {
		return err
	}
	a.people.Unexpect()
	return nil
}
