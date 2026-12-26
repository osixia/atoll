package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"path/filepath"
	"slices"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/policystore"
	mdmexchangev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmexchange/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/mdmexchange"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strictjson"
	"google.golang.org/protobuf/proto"
)

const (
	mdmExchangeName    = "mdm-exchange.json"
	mdmExchangeVersion = 1
	maxMDMExchangeFile = 64 << 10
	// maxMDMNumber is far above what a computer counts: an MDM that gives
	// more would leave no number to go on with.
	maxMDMNumber = 1 << 62
	// maxMDMRevision and maxRefusedPeople are what the MDM reads.
	maxMDMRevision   = 1 << 53
	maxRefusedPeople = 64
	// mdmExchangeTime bounds an exchange, on a slow link too.
	mdmExchangeTime = 5 * time.Minute
	// maxMDMRounds bounds the exchanges in a row: the whole queue of the
	// journal (mdmjournal.MaxRecords by MaxBatch), and two more.
	maxMDMRounds = 10
)

var (
	errMDMUnknown = errors.New("the MDM does not know this enrollment")
	errMDMRemoved = errors.New("the computer was removed from the MDM")
	errMDMVersion = errors.New("the MDM does not speak this version of the exchange")
	// errMDMChallenged: a challenge again for the answer to one.
	errMDMChallenged = errors.New("the MDM does not take the answer to its challenge")
	errMDMKept       = errors.New("file of the exchanges with the MDM not valid")
)

// mdmHereError is a failure of this computer, not of the MDM: another MDM
// would not do better.
type mdmHereError struct{ err error }

func (e mdmHereError) Error() string { return e.err.Error() }
func (e mdmHereError) Unwrap() error { return e.err }

// mdmAddress is how an MDM is reached: what the organization file gives.
type mdmAddress struct {
	Origin      string `json:"origin"`
	ExchangeKey []byte `json:"exchangeKey"`
	Authority   []byte `json:"authority"`
}

func (a mdmAddress) same(b mdmAddress) bool {
	return a.Origin == b.Origin && bytes.Equal(a.ExchangeKey, b.ExchangeKey) && bytes.Equal(a.Authority, b.Authority)
}

// mdmExchangeFile is what outlives an exchange.
type mdmExchangeFile struct {
	Version int `json:"version"`
	// Number is that of the last message, written before it is sent.
	Number uint64 `json:"number"`
	// LastUnix is when an MDM last accepted an exchange, and MDM which: the
	// way back while the one of the organization file accepts none.
	LastUnix int64        `json:"lastUnix,omitempty"`
	MDM      *mdmAddress  `json:"mdm,omitempty"`
	Refusals []mdmRefusal `json:"refusals,omitempty"`
}

// mdmRefusal is a Refusal of mdmreport.
type mdmRefusal struct {
	Part     mdmreportv1.RefusedPart   `json:"part"`
	Reason   mdmreportv1.RefusalReason `json:"reason"`
	Revision uint64                    `json:"revision,omitempty"`
	Person   string                    `json:"person,omitempty"`
}

// valid tells what the MDM reads, or it would refuse the whole state: a
// person is always named, but by a document that does not read.
func (r mdmRefusal) valid() bool {
	if r.Part == 0 || mdmreportv1.RefusedPart_name[int32(r.Part)] == "" || r.Reason == 0 || mdmreportv1.RefusalReason_name[int32(r.Reason)] == "" ||
		r.Revision > maxMDMRevision {
		return false
	}
	if r.Part != mdmreportv1.RefusedPart_REFUSED_PART_PERSON {
		return r.Person == ""
	}
	return policy.ValidMDMPerson(r.Person) || r.Person == "" && r.Reason == mdmreportv1.RefusalReason_REFUSAL_REASON_INVALID
}

func (r mdmRefusal) about(o mdmRefusal) bool { return r.Part == o.Part && r.Person == o.Person }

func loadMDMExchange(path string) (mdmExchangeFile, error) {
	none := mdmExchangeFile{Version: mdmExchangeVersion}
	data, err := readSmall(path, maxMDMExchangeFile)
	if errors.Is(err, fs.ErrNotExist) {
		return none, nil
	}
	if err != nil {
		return none, err
	}
	f, err := readMDMExchange(data)
	if err != nil {
		return none, err
	}
	return f, nil
}

func readMDMExchange(data []byte) (mdmExchangeFile, error) {
	var f mdmExchangeFile
	if err := strictjson.Unmarshal(data, &f); err != nil {
		return f, err
	}
	valid := f.Version == mdmExchangeVersion && f.Number <= maxMDMNumber && f.LastUnix >= 0 && len(f.Refusals) <= maxRefusedPeople+3
	if f.MDM != nil {
		_, err := orgfile.KEM.NewPublicKey(f.MDM.ExchangeKey)
		valid = valid && err == nil && f.MDM.Origin != "" && len(f.MDM.Authority) != 0
	}
	for i, r := range f.Refusals {
		valid = valid && r.valid() && !slices.ContainsFunc(f.Refusals[:i], r.about)
	}
	if !valid {
		return f, errMDMKept
	}
	return f, nil
}

// keeps is what is kept now, only read.
func (c *mdmClient) keeps() mdmExchangeFile {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.kept
}

// keep writes what change makes of the file, then holds it: the exchanges,
// and a folder of the MDM accepted meanwhile (folderAccepted).
func (c *mdmClient) keep(change func(*mdmExchangeFile)) error {
	c.keeping.Lock()
	defer c.keeping.Unlock()
	next := c.keeps()
	change(&next)
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := writeAtomic(c.path, data); err != nil {
		return err
	}
	c.mu.Lock()
	c.kept = next
	c.mu.Unlock()
	return nil
}

// mdmOrganization is the organization file the computer of an MDM follows:
// the last that came with its documents, else that of its enrollment.
// Checked when it came.
func mdmOrganization(policies *policystore.Store, organizationDir string) (*orgfile.File, error) {
	raw := policies.MDMFile()
	if raw == nil {
		var err error
		if raw, err = readKept(filepath.Join(organizationDir, orgfile.Name)); err != nil {
			return nil, err
		}
	}
	file, err := orgfile.Read(raw, time.Time{})
	if err == nil && file.Mdm == nil {
		err = errors.New("the organization file names no MDM")
	}
	return file, err
}

// mdmRound is what an exchange accepted leaves to do.
type mdmRound struct {
	// behind: the MDM knows a higher number, and left the state out.
	behind bool
	// applied: something new was, to tell the MDM.
	applied bool
	// more of the journal waits.
	more bool
}

// sync exchanges until nothing is left to do now, in a bounded number.
func (c *mdmClient) sync(ctx context.Context) error {
	var raised, told bool
	for range maxMDMRounds {
		r, err := c.round(ctx)
		if err != nil {
			return err
		}
		if !(r.behind && !raised) && !(r.applied && !told) && !r.more {
			return nil
		}
		raised, told = raised || r.behind, told || r.applied
	}
	return nil
}

// round makes one exchange: with the MDM of the organization file, else, that
// one not making it, with the last that accepted one (ARCHITECTURE.md 7.3,
// « Adresse »). Neither making it, the error is that of the first: the
// former may well say the computer was removed from it.
func (c *mdmClient) round(ctx context.Context) (mdmRound, error) {
	file, err := mdmOrganization(c.policies, c.organizationDir)
	if err != nil {
		return mdmRound{}, err
	}
	current := mdmAddress{Origin: file.Mdm.Origin, ExchangeKey: file.Mdm.ExchangeKey, Authority: file.Mdm.TlsAuthorityDer}
	r, err := c.converse(ctx, current, file)
	former := c.keeps().MDM
	var here mdmHereError
	if err == nil || ctx.Err() != nil || former == nil || former.same(current) || errors.As(err, &here) {
		return r, err
	}
	log.Printf("MDM: no exchange with the new one, the former one tried: %v", err)
	again, formerErr := c.converse(ctx, *former, file)
	if formerErr != nil {
		log.Printf("MDM: no exchange with the former one: %v", formerErr)
		return r, err
	}
	return again, nil
}

// converse makes one exchange with the MDM at to, its challenge answered at
// once, and does what its answer says.
func (c *mdmClient) converse(ctx context.Context, to mdmAddress, file *orgfile.File) (mdmRound, error) {
	sent, a, err := c.send(ctx, to, file, nil)
	if err == nil && a.Outcome == mdmexchangev1.Outcome_OUTCOME_CHALLENGE {
		sent, a, err = c.send(ctx, to, file, a.Challenge)
	}
	if err != nil {
		return mdmRound{}, err
	}
	switch a.Outcome {
	case mdmexchangev1.Outcome_OUTCOME_DONE:
		return c.accepted(ctx, to, sent, a)
	case mdmexchangev1.Outcome_OUTCOME_ENROLLMENT_UNKNOWN:
		err = errMDMUnknown
	case mdmexchangev1.Outcome_OUTCOME_REMOVED:
		err = errMDMRemoved
	case mdmexchangev1.Outcome_OUTCOME_VERSION_UNKNOWN:
		err = errMDMVersion
	default:
		err = errMDMChallenged
	}
	return mdmRound{}, err
}

// mdmSent is what a message told, for its answer.
type mdmSent struct {
	number uint64
	erased []envlist.Erased
}

// send sends one message to the MDM at to, and opens its answer.
func (c *mdmClient) send(ctx context.Context, to mdmAddress, file *orgfile.File, challenge []byte) (mdmSent, *mdmexchangev1.Answer, error) {
	var sent mdmSent
	fail := func(err error) (mdmSent, *mdmexchangev1.Answer, error) { return sent, nil, err }
	failHere := func(err error) (mdmSent, *mdmexchangev1.Answer, error) { return fail(mdmHereError{err}) }
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	id, err := c.identity()
	if err != nil {
		return failHere(err)
	}
	if err := c.keep(func(f *mdmExchangeFile) { f.Number++ }); err != nil {
		return failHere(err)
	}
	sent.number = c.keeps().Number
	m := &mdmexchangev1.Exchange{Version: mdmexchange.Version, Number: sent.number, OrganizationFile: file.Fingerprint[:], AdministratorCode: c.code.codeToSend()}
	if challenge != nil {
		m.Enrollment = &mdmexchangev1.EnrollmentConfirmation{Challenge: challenge, Request: id.Request[:], InventoryId: id.Inventory}
	}
	if m.State, sent.erased, err = c.state(); err != nil {
		return failHere(err)
	}
	m.Assistance = c.assistance()
	_, lists, _ := c.policies.MDMTrust()
	for _, l := range lists.All() {
		digest := sha256.Sum256(l)
		m.RevocationLists = append(m.RevocationLists, digest[:])
	}
	if c.journal != nil {
		m.JournalKey = c.journal.journalKeyToSend()
		batch, err := c.journal.journalToSend()
		if err != nil {
			// The rest goes all the same.
			log.Printf("MDM: journal not given: %v", err)
		} else if batch != nil {
			if m.Journal, err = proto.Marshal(batch); err != nil {
				return failHere(err)
			}
		}
	}
	link := mdmexchange.Link{Origin: to.Origin, Computer: id.Computer}
	sealed, pending, err := mdmexchange.Seal(link, to.ExchangeKey, id.Signer, m)
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(ctx, mdmExchangeTime)
	defer cancel()
	// The space may have closed meanwhile.
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	raw, err := c.transport.Exchange(ctx, to.Origin, to.Authority, func(key *ecdsa.PublicKey) ([]byte, error) {
		return mdmexchange.Certificate(link, id.Signer, key, time.Now())
	}, sealed)
	if err != nil {
		return fail(err)
	}
	a, err := pending.Open(raw)
	return sent, a, err
}

// assistance is the request of the person waiting, nil without. One the MDM
// would not read would make it refuse the whole message.
func (c *mdmClient) assistance() *mdmexchangev1.AssistanceRequest {
	if c.asking == nil {
		return nil
	}
	r := c.asking.assistanceToSend()
	if r == nil {
		return nil
	}
	if policy.ValidatePublicName(r.ComputerName) != nil {
		r.ComputerName = ""
	}
	if err := mdmexchange.CheckAssistance(r); err != nil {
		log.Printf("MDM: request for assistance not given: %v", err)
		return nil
	}
	return r
}

// state is the DeviceState, encoded, with the erased islets it tells.
func (c *mdmClient) state() ([]byte, []envlist.Erased, error) {
	s, kept := c.sources, c.keeps()
	var erased []envlist.Erased
	if s.erased != nil {
		erased = s.erased()
		s.erased = func() []envlist.Erased { return erased }
	}
	s.lastExchange = func() time.Time {
		if kept.LastUnix == 0 {
			return time.Time{}
		}
		return time.Unix(kept.LastUnix, 0)
	}
	state := s.mdmState()
	for _, r := range kept.Refusals {
		state.Refusals = append(state.Refusals, &mdmreportv1.Refusal{Part: r.Part, Reason: r.Reason, Revision: r.Revision, Person: r.Person})
	}
	raw, err := proto.Marshal(state)
	return raw, erased, err
}
