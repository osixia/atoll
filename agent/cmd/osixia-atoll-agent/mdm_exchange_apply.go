package main

import (
	"context"
	"errors"
	"log"
	"slices"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
	contract "github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	mdmexchangev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmexchange/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strict"
)

const (
	// mdmAdditionTime bounds the people of an answer, who wait for an import
	// or an export under way: no exchange runs meanwhile. The MDM gives the
	// others again.
	mdmAdditionTime = 2 * time.Minute
	// maxMDMAdditions bounds them: more than a computer has places for.
	maxMDMAdditions = 64
)

// accepted does what the answer a of the MDM at to says, in the order of
// ARCHITECTURE.md 7.3 (« Ordre dans l’agent »). This MDM is noted first: a
// new organization file may name one that never answers.
func (c *mdmClient) accepted(ctx context.Context, to mdmAddress, sent mdmSent, a *mdmexchangev1.Answer) (mdmRound, error) {
	if err := c.keep(func(f *mdmExchangeFile) {
		f.LastUnix, f.MDM = time.Now().Unix(), &to
		if a.Number <= maxMDMNumber/2 {
			f.Number = max(f.Number, a.Number)
		}
	}); err != nil {
		return mdmRound{}, mdmHereError{err}
	}
	c.mu.Lock()
	c.interval = mdmInterval
	if a.NextSeconds != 0 {
		c.interval = min(max(time.Duration(a.NextSeconds)*time.Second, mdmMinInterval), mdmMaxInterval)
	}
	c.mu.Unlock()
	// Not cut with the space: what was received is applied whole.
	ctx = context.WithoutCancel(ctx)
	r := mdmRound{behind: a.Number > sent.number, more: c.confirm(ctx, sent, a)}
	r.applied = c.apply(ctx, a)
	if a.SearchUpdates {
		c.searchUpdates()
	}
	return r, nil
}

// confirm takes what the MDM durably keeps, given again otherwise, and
// tells whether more of the journal waits.
func (c *mdmClient) confirm(ctx context.Context, sent mdmSent, a *mdmexchangev1.Answer) (more bool) {
	failed := func(what string, err error) bool {
		if err != nil {
			log.Printf("MDM: %s confirmed, not noted: %v", what, err)
		}
		return err != nil
	}
	if a.Number == sent.number && len(sent.erased) != 0 {
		failed("erased islets", c.erasedGiven(sent.erased))
	}
	if a.AdministratorCode != nil {
		_, err := c.code.confirmCode(ctx, a.AdministratorCode.Id)
		failed("administrator code", err)
	}
	if a.Assistance != nil && c.asking != nil {
		_, err := c.asking.confirmAssistance(a.Assistance.Id)
		failed("request for assistance", err)
	}
	if c.journal == nil {
		return false
	}
	if a.JournalKey != nil {
		failed("key of the journal", c.journal.confirmJournalKey(a.JournalKey))
	}
	if a.Journal == nil || failed("journal", c.journal.confirmJournal(a.Journal)) {
		return false
	}
	batch, err := c.journal.journalToSend()
	return err == nil && batch != nil
}

// apply applies what the computer did not have: the revocation lists alone;
// then the organization file, the documents and the lists again, all or
// none; then the people, unless the lists were refused. It tells whether
// the MDM is to be told of something new.
func (c *mdmClient) apply(ctx context.Context, a *mdmexchangev1.Answer) (applied bool) {
	now := time.Now()
	receive := func(r policystore.MDMReceived) func() (bool, error) {
		r.Lists, r.Now = a.RevocationLists, now
		return func() (bool, error) { return receiveMDM(c.policies, c.organizationDir, r) }
	}
	if len(a.RevocationLists) != 0 {
		changed, ok := c.attempt([]mdmRefusal{{Part: mdmreportv1.RefusedPart_REFUSED_PART_REVOCATION_LISTS}}, receive(policystore.MDMReceived{}))
		if changed {
			c.applied()
		}
		if !ok {
			return false
		}
	}
	var parts []mdmRefusal
	var received policystore.MDMReceived
	if len(a.OrganizationFile) != 0 {
		received.File = a.OrganizationFile
		parts = append(parts, mdmRefusal{Part: mdmreportv1.RefusedPart_REFUSED_PART_ORGANIZATION_FILE})
	}
	if len(a.Documents) != 0 {
		received.Documents = a.Documents
		parts = append(parts, mdmRefusal{Part: mdmreportv1.RefusedPart_REFUSED_PART_SETTINGS, Revision: c.highest(a.Documents)})
	}
	if len(parts) != 0 {
		if applied, _ = c.attempt(parts, receive(received)); applied {
			c.applied()
		}
	}
	ctx, cancel := context.WithTimeout(ctx, mdmAdditionTime)
	defer cancel()
	for _, raw := range a.Additions[:min(len(a.Additions), maxMDMAdditions)] {
		if ctx.Err() != nil {
			break
		}
		added, _ := c.attempt(c.personRefused(raw), func() (bool, error) { return c.additions.Receive(ctx, raw, now) })
		applied = applied || added
	}
	return applied
}

// attempt applies parts by do, and keeps why it was refused, to tell the
// MDM until another is accepted. The refusals of parts go before: a cut
// leaves none of what was applied, and what was not is given again. Of
// several parts, the organization file, first, is the one refused when the
// error says so, the last otherwise.
func (c *mdmClient) attempt(parts []mdmRefusal, do func() (bool, error)) (changed, ok bool) {
	ofParts := func(r mdmRefusal) bool { return slices.ContainsFunc(parts, r.about) }
	before := slices.DeleteFunc(slices.Clone(c.keeps().Refusals), func(r mdmRefusal) bool { return !ofParts(r) })
	if err := c.refuse(func(l []mdmRefusal) []mdmRefusal { return slices.DeleteFunc(l, ofParts) }); err != nil {
		log.Printf("MDM: nothing applied, the disk does not write: %v", err)
		return false, false
	}
	changed, err := do()
	if err == nil || changed {
		if err != nil {
			log.Printf("MDM: applied, perhaps not durably: %v", err)
		}
		return changed, true
	}
	log.Printf("MDM: refused: %v", err)
	refused := parts[len(parts)-1]
	if errors.Is(err, policystore.ErrMDMFile) {
		refused = parts[0]
	}
	refused.Reason = refusalReason(err)
	if err := c.refuse(func(l []mdmRefusal) []mdmRefusal {
		l = append(l, before...)
		if !refused.valid() || errors.Is(err, context.DeadlineExceeded) {
			return l
		}
		l = append(slices.DeleteFunc(l, refused.about), refused)
		person := func(r mdmRefusal) bool { return r.Part == mdmreportv1.RefusedPart_REFUSED_PART_PERSON }
		if people := slices.DeleteFunc(slices.Clone(l), func(r mdmRefusal) bool { return !person(r) }); len(people) > maxRefusedPeople {
			oldest := slices.IndexFunc(l, person)
			l = slices.Delete(l, oldest, oldest+1)
		}
		return l
	}); err != nil {
		log.Printf("MDM: refusal not kept: %v", err)
	}
	return false, false
}

// refuse keeps what change makes of a copy of the refusals.
func (c *mdmClient) refuse(change func([]mdmRefusal) []mdmRefusal) error {
	before := c.keeps().Refusals
	if slices.Equal(change(slices.Clone(before)), before) {
		return nil
	}
	return c.keep(func(f *mdmExchangeFile) { f.Refusals = change(slices.Clone(f.Refusals)) })
}

// folderAccepted follows a folder of the MDM accepted on a key
// (importMDMFolder), as what an exchange gives and the computer accepts:
// the settings refused before are no longer told, nor the lists when it
// brought some. One given again that changes nothing leaves the refusal of
// settings more recent than its own.
func (c *mdmClient) folderAccepted(documents, lists [][]byte, changed bool) {
	revision := c.highest(documents)
	if err := c.refuse(func(l []mdmRefusal) []mdmRefusal {
		return slices.DeleteFunc(l, func(r mdmRefusal) bool {
			return r.Part == mdmreportv1.RefusedPart_REFUSED_PART_SETTINGS && (changed || r.Revision <= revision) ||
				r.Part == mdmreportv1.RefusedPart_REFUSED_PART_REVOCATION_LISTS && len(lists) != 0
		})
	}); err != nil {
		log.Printf("MDM: settings of a folder accepted, their refusal still kept: %v", err)
	}
}

// refusalReason is the reason of err. A cause not known may pass: the MDM
// gives again what failed.
func refusalReason(err error) mdmreportv1.RefusalReason {
	for _, r := range []struct {
		cause  error
		reason mdmreportv1.RefusalReason
	}{
		// The causes that are of another kind too come first.
		{orgca.ErrExpired, mdmreportv1.RefusalReason_REFUSAL_REASON_EXPIRED},
		{orgca.ErrRevoked, mdmreportv1.RefusalReason_REFUSAL_REASON_REVOKED},
		{orgca.ErrUnknownAuthority, mdmreportv1.RefusalReason_REFUSAL_REASON_OTHER_ORGANIZATION},
		{orgfile.ErrOtherOrganization, mdmreportv1.RefusalReason_REFUSAL_REASON_OTHER_ORGANIZATION},
		{orgfile.ErrOlder, mdmreportv1.RefusalReason_REFUSAL_REASON_OLDER},
		{policystore.ErrMDMOlder, mdmreportv1.RefusalReason_REFUSAL_REASON_OLDER},
		{policystore.ErrMissing, mdmreportv1.RefusalReason_REFUSAL_REASON_FILE_MISSING},
		{policystore.ErrMDMConflict, mdmreportv1.RefusalReason_REFUSAL_REASON_CONFLICT},
		{policystore.ErrMDMFull, mdmreportv1.RefusalReason_REFUSAL_REASON_FULL},
		{errPersonsFull, mdmreportv1.RefusalReason_REFUSAL_REASON_FULL},
		{errNoAccountLeft, mdmreportv1.RefusalReason_REFUSAL_REASON_FULL},
		{errAdditionKnown, mdmreportv1.RefusalReason_REFUSAL_REASON_PERSON_KNOWN},
		{errAdditionRemoved, mdmreportv1.RefusalReason_REFUSAL_REASON_PERSON_REMOVED},
		{policystore.ErrMDMInvalid, mdmreportv1.RefusalReason_REFUSAL_REASON_INVALID},
		{policystore.ErrMDMLeft, mdmreportv1.RefusalReason_REFUSAL_REASON_INVALID},
		{orgfile.ErrInvalid, mdmreportv1.RefusalReason_REFUSAL_REASON_INVALID},
		{orgca.ErrInvalid, mdmreportv1.RefusalReason_REFUSAL_REASON_INVALID},
		{contract.ErrInvalid, mdmreportv1.RefusalReason_REFUSAL_REASON_INVALID},
		{errPersonUnknown, mdmreportv1.RefusalReason_REFUSAL_REASON_INVALID},
		{errPersonName, mdmreportv1.RefusalReason_REFUSAL_REASON_INVALID},
		{errEnrolledData, mdmreportv1.RefusalReason_REFUSAL_REASON_INVALID},
	} {
		if errors.Is(err, r.cause) {
			return r.reason
		}
	}
	return mdmreportv1.RefusalReason_REFUSAL_REASON_FAILED
}

// highest is the highest revision of documents that read by their chain
// alone, 0 without: only to name what is refused.
func (c *mdmClient) highest(documents [][]byte) (revision uint64) {
	anchor, _, _ := c.policies.MDMTrust()
	for _, raw := range documents {
		if d, err := policy.ReadKeptMDM(raw, anchor); err == nil && d.Revision <= maxMDMRevision {
			revision = max(revision, d.Revision)
		}
	}
	return revision
}

// personRefused names the person of raw, a document of an addition, for its
// refusal alone, before anything of it is checked. One that does not read
// names nobody: its refusal goes with the next person accepted.
func (c *mdmClient) personRefused(raw []byte) []mdmRefusal {
	parts := []mdmRefusal{{Part: mdmreportv1.RefusedPart_REFUSED_PART_PERSON}}
	envelope, a := new(enrollmentv1.SignedEnrollment), new(enrollmentv1.PersonAddition)
	if len(raw) > contract.MaxPersonAddition || strict.Unmarshal(raw, envelope) != nil || strict.Unmarshal(envelope.Payload, a) != nil ||
		!policy.ValidMDMPerson(a.GetPerson().GetId()) {
		return parts
	}
	return append(parts, mdmRefusal{Part: mdmreportv1.RefusedPart_REFUSED_PART_PERSON, Person: a.Person.Id, Revision: c.highest([][]byte{a.Policy})})
}
