package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
	contract "github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// A person the MDM adds to a computer already enrolled (ARCHITECTURE.md
// 8.2, « Personne ajoutée par le MDM », and 15).

const annesCode = "2345-6789-ABCD-EFGH-JKMN-PQRS"

// enrolledComputer is a computer of our ISO enrolled with Lucie, started
// again since.
func enrolledComputer(t *testing.T) *enrollingComputer {
	t.Helper()
	c := newEnrollingComputer(t)
	if err := c.o.Respond(t.Context(), c.response(enrolledPerson(t, "lucie", "Lucie", luciesCode, nil, nil))); err != nil {
		t.Fatal(err)
	}
	c.start()
	return c
}

func (c *enrollingComputer) anchor() policy.MDMAnchor {
	return policy.MDMAnchor{Authorities: c.mdm.Authorities(), Computer: "poste-01"}
}

func (c *enrollingComputer) policyOf(computer, id string, revision uint64, p policy.Policy) []byte {
	c.t.Helper()
	data, err := json.Marshal(p)
	if err != nil {
		c.t.Fatal(err)
	}
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: computer, Kind: policy.MDMPerson, Person: id, Revision: revision, Document: data}, c.mdm.Signer)
	if err != nil {
		c.t.Fatal(err)
	}
	return raw
}

var withoutUSB = policy.Policy{USB: &policy.Setting[policy.Permission]{Value: false}}

// addition is the document by which the MDM adds person at revision.
func (c *enrollingComputer) addition(person *enrollmentv1.EnrolledPerson, revision uint64) []byte {
	c.t.Helper()
	raw, err := contract.NewPersonAddition(person, c.policyOf("poste-01", person.Id, revision, withoutUSB), c.mdm.Signer, c.anchor(), orgca.At{Now: c.now})
	if err != nil {
		c.t.Fatal(err)
	}
	return raw
}

// kept is every file the agent keeps, by its path: what a refusal leaves
// as it was.
func (c *enrollingComputer) kept() map[string]string {
	c.t.Helper()
	files := map[string]string{}
	for _, dir := range []string{c.agentDir, c.policiesDir, c.peopleDir} {
		err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return err
			}
			raw, err := os.ReadFile(path)
			files[path] = string(raw)
			return err
		})
		if err != nil {
			c.t.Fatal(err)
		}
	}
	return files
}

// refused checks that raw is refused, by want if given, and changes
// nothing, on the disk nor of the places left.
func (c *enrollingComputer) refused(name string, raw []byte, want error) {
	c.t.Helper()
	before := c.kept()
	added, err := c.additions.Receive(c.t.Context(), raw, c.now)
	if err == nil || added || want != nil && !errors.Is(err, want) {
		c.t.Errorf("%s: added %v, %v", name, added, err)
	}
	if !reflect.DeepEqual(before, c.kept()) {
		c.t.Errorf("%s: something written", name)
	}
	if c.people.expected != "" {
		c.t.Errorf("%s: a place kept", name)
	}
}

// ready checks that Anne is there whole, waiting for her code, which lets
// her in and opens her secrets, once the computer started again.
func (c *enrollingComputer) ready(when string) {
	c.t.Helper()
	if _, err := os.Lstat(c.additions.path); !errors.Is(err, os.ErrNotExist) {
		c.t.Fatalf("%s: record still there: %v", when, err)
	}
	if !c.people.Enrolled("anne") || len(c.people.List()) != 2 || !c.pending.Sealed("anne") || c.pending.quarantined.Load() != 0 || c.people.expected != "" {
		c.t.Fatalf("%s: not whole: %+v", when, c.people.List())
	}
	if p := c.policies.Effective("anne"); p.USB == nil || p.USB.Value {
		c.t.Fatalf("%s: without her policy", when)
	}
	c.current = "anne"
	defer func() { c.current = "" }()
	if !c.admitted.Required() {
		c.t.Fatalf("%s: let in without her code", when)
	}
	if err := c.admitted.Admit(luciesCode); !errors.Is(err, errAdmissionWrong) {
		c.t.Fatalf("%s: the code of another: %v", when, err)
	}
	if err := c.admitted.Admit(annesCode); err != nil || c.admitted.Required() || c.opened("anne") == nil {
		c.t.Fatalf("%s: her code: %v", when, err)
	}
}

func anne(t *testing.T) *enrollmentv1.EnrolledPerson {
	state, secrets := secretsOfLucie(t)
	return enrolledPerson(t, "anne", "Anne", annesCode, state, secrets)
}

func TestMDMAddsPerson(t *testing.T) {
	c := enrolledComputer(t)
	c.current = "lucie"
	if err := c.admitted.Admit(luciesCode); err != nil {
		t.Fatal(err)
	}
	c.current = ""
	told := 0
	c.additions.changed = func() { told++ }
	raw := c.addition(anne(t), 1)
	if added, err := c.additions.Receive(t.Context(), raw, c.now); err != nil || !added || told != 1 {
		t.Fatalf("not added: %v", err)
	}
	if !c.admitted.isAdmitted("lucie") {
		t.Fatal("the admission of another changed")
	}
	// The same again adds nothing, now or once started again.
	before := c.kept()
	for range 2 {
		if added, err := c.additions.Receive(t.Context(), raw, c.now); err != nil || added {
			t.Fatalf("again: added %v, %v", added, err)
		}
		if !reflect.DeepEqual(before, c.kept()) {
			t.Fatal("again: something written")
		}
		c.start()
	}
	c.ready("added")

	// Once she started and has a newer policy, still nothing: she stays let
	// in, her policy too.
	if _, err := c.policies.InstallMDM(c.anchor(), [][]byte{c.policyOf("poste-01", "anne", 5, policy.Policy{})}, nil, c.now); err != nil {
		t.Fatal(err)
	}
	if added, err := c.additions.Receive(t.Context(), raw, c.now); err != nil || added {
		t.Fatalf("after a newer policy: added %v, %v", added, err)
	}
	if !c.admitted.isAdmitted("anne") || c.policies.MDMRevision(policy.MDMPerson, "anne") != 5 {
		t.Fatal("a person who started changed")
	}
	// Another document for her never replaces her, older or newer.
	c.refused("older, for a person here", c.addition(enrolledPerson(t, "anne", "Anne", paulsCode, nil, nil), 4), policystore.ErrMDMOlder)
	c.refused("newer, for a person here", c.addition(enrolledPerson(t, "anne", "Anne", paulsCode, nil, nil), 9), errAdditionKnown)
	c.refused("for a person of the enrollment", c.addition(enrolledPerson(t, "lucie", "Lucie", paulsCode, nil, nil), 9), errAdditionKnown)
}

func TestMDMAdditionRefused(t *testing.T) {
	c := enrolledComputer(t)
	good := c.addition(anne(t), 3)

	altered := append([]byte(nil), good...)
	altered[len(altered)/2] ^= 1
	c.refused("altered", altered, contract.ErrInvalid)
	c.refused("empty", nil, contract.ErrInvalid)

	elsewhere := c.anchor()
	elsewhere.Computer = "poste-02"
	other, err := contract.NewPersonAddition(anne(t), c.policyOf("poste-02", "anne", 3, withoutUSB), c.mdm.Signer, elsewhere, orgca.At{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	c.refused("another computer", other, contract.ErrInvalid)

	stranger := newEnrollingComputer(t)
	c.refused("another organization", stranger.addition(anne(t), 3), contract.ErrInvalid)

	// Older than the policy the MDM gave for her, or as old.
	if _, err := c.policies.InstallMDM(c.anchor(), [][]byte{c.policyOf("poste-01", "anne", 4, policy.Policy{})}, nil, c.now); err != nil {
		t.Fatal(err)
	}
	c.refused("older", good, policystore.ErrMDMOlder)
	c.refused("as old", c.addition(anne(t), 4), policystore.ErrMDMOlder)

	// Expired at the clock of the computer.
	before := c.kept()
	if _, err := c.additions.Receive(t.Context(), c.addition(anne(t), 5), c.now.AddDate(200, 0, 0)); err == nil || !reflect.DeepEqual(before, c.kept()) {
		t.Fatalf("expired: %v", err)
	}

	// Its key revoked by a list the computer keeps.
	revoked := c.addition(anne(t), 6)
	c.revoke()
	c.refused("revoked", revoked, contract.ErrInvalid)
}

// revoke has the computer keep a list that revokes the key of the MDM.
func (c *enrollingComputer) revoke() {
	c.t.Helper()
	list, err := c.mdm.Authority.Revoke(big.NewInt(1), []*big.Int{leafOf(c.t, c.mdm.Signer).SerialNumber}, c.now)
	if err != nil {
		c.t.Fatal(err)
	}
	if _, _, err := c.policies.ReceiveMDM(policystore.MDMReceived{Lists: [][]byte{list}, Now: c.now}); err != nil {
		c.t.Fatal(err)
	}
}

func TestMDMAdditionOnlyOnEnrolledISO(t *testing.T) {
	c := newEnrollingComputer(t)
	raw := c.addition(anne(t), 1)
	c.refused("not enrolled", raw, policystore.ErrNotManaged)
	c = enrolledComputer(t)
	c.additions.iso = false
	c.refused("added session", c.addition(anne(t), 1), errAdditionSession)
}

// The identifier of a person added here is hers alone; one removed never
// comes back, but the same human being does under another.
func TestMDMAdditionOfAnotherPerson(t *testing.T) {
	c := enrolledComputer(t)
	id, err := c.people.Add("Anne")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.admitted.Grant(id); err != nil {
		t.Fatal(err)
	}
	c.refused("person added here", c.addition(enrolledPerson(t, id, "Anne", annesCode, nil, nil), 1), errAdditionKnown)
	if !c.admitted.isAdmitted(id) || c.policies.MDMRevision(policy.MDMPerson, id) != 0 {
		t.Fatal("person added here changed")
	}

	raw := c.addition(anne(t), 1)
	if added, err := c.additions.Receive(t.Context(), raw, c.now); err != nil || !added {
		t.Fatal(err)
	}
	if err := c.people.markRemoved("anne"); err != nil {
		t.Fatal(err)
	}
	c.refused("removed, the same document", raw, errAdditionRemoved)
	c.refused("removed, a newer one", c.addition(anne(t), 2), errAdditionRemoved)
	again := enrolledPerson(t, "anne2", "Anne", annesCode, nil, nil)
	if added, err := c.additions.Receive(t.Context(), c.addition(again, 1), c.now); err != nil || !added {
		t.Fatalf("given again under another identifier: %v", err)
	}
}

// longAddition is what the MDM would sign for person without the checks of
// contract.NewPersonAddition.
func (c *enrollingComputer) longAddition(person *enrollmentv1.EnrolledPerson) []byte {
	c.t.Helper()
	encoding := proto.MarshalOptions{Deterministic: true}
	payload, err := encoding.Marshal(&enrollmentv1.PersonAddition{Person: person, Policy: c.signedByHand(person.Id)})
	if err != nil {
		c.t.Fatal(err)
	}
	raw, err := encoding.Marshal(&enrollmentv1.SignedEnrollment{Payload: payload, Certificate: c.mdm.Signer.Certificate,
		Signature: ed25519.Sign(c.mdm.Signer.Key, append([]byte("osixia-atoll person addition v1\x00"), payload...))})
	if err != nil {
		c.t.Fatal(err)
	}
	return raw
}

// The identifier names her account: at the bound she is added, past it she
// is refused before anything is written, and the next one passes.
func TestMDMAdditionPersonIDBound(t *testing.T) {
	c := enrolledComputer(t)
	long, longer := strings.Repeat("a", policy.MaxPersonID), strings.Repeat("a", policy.MaxPersonID+1)
	c.refused("too long", c.longAddition(enrolledPerson(t, longer, "Anne", annesCode, nil, nil)), contract.ErrInvalid)
	if added, err := c.additions.Receive(t.Context(), c.longAddition(enrolledPerson(t, long, "Anne", annesCode, nil, nil)), c.now); err != nil || !added || c.people.Account(long) == 0 {
		t.Fatalf("%d characters: added %v, %v", len(long), added, err)
	}
	// A record an older version accepted holds nothing back.
	record, _ := json.Marshal(additionRecord{Person: longer, Document: c.longAddition(enrolledPerson(t, longer, "Anne", annesCode, nil, nil)), Accepted: c.now.Unix()})
	if err := writePending(c.additions.path, record); err != nil {
		t.Fatal(err)
	}
	if added, err := c.additions.Receive(t.Context(), c.addition(anne(t), 1), c.now); err != nil || !added {
		t.Fatalf("after a record too long: added %v, %v", added, err)
	}
}

// nextUID makes n the next number of account given.
func (c *enrollingComputer) nextUID(n int) {
	c.t.Helper()
	c.people.mu.Lock()
	defer c.people.mu.Unlock()
	c.people.f.NextUID = n
	if err := c.people.save(); err != nil {
		c.t.Fatal(err)
	}
}

// No account number left: refused before anything is written. The last one
// is kept for a person accepted, against an addition here.
func TestMDMAdditionAccountNumbers(t *testing.T) {
	c := enrolledComputer(t)
	c.nextUID(personUIDLast + 1)
	c.refused("no number left", c.addition(anne(t), 1), errNoAccountLeft)
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	c = enrolledComputer(t)
	c.nextUID(personUIDLast)
	raw := c.addition(anne(t), 1)
	if err := os.Chmod(c.peopleDir, 0o500); err != nil {
		t.Fatal(err)
	}
	_, err := c.additions.Receive(t.Context(), raw, c.now)
	if chmodErr := os.Chmod(c.peopleDir, 0o700); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	if err == nil {
		t.Fatal("added without being kept")
	}
	if _, err := c.people.Add("Paul"); !errors.Is(err, errNoAccountLeft) {
		t.Fatalf("her number taken: %v", err)
	}
	if added, err := c.additions.Receive(t.Context(), raw, c.now); err != nil || !added || c.people.Account("anne") != personUIDLast {
		t.Fatalf("not ended: added %v, %v", added, err)
	}
}

// Accepted, then refused for good at its end: dropped, nothing of her kept,
// and the next addition passes. The document that meets it is told.
func TestMDMAdditionRefusedForGoodAtItsEnd(t *testing.T) {
	c := enrolledComputer(t)
	record, _ := json.Marshal(additionRecord{Person: "anne", Document: c.addition(anne(t), 1), Accepted: c.now.Unix()})
	if err := writePending(c.additions.path, record); err != nil {
		t.Fatal(err)
	}
	print, _ := contract.ActivationPrint(annesCode)
	if err := c.admitted.SetActivationPrint("anne", print[:]); err != nil {
		t.Fatal(err)
	}
	next := c.people.f.NextUID
	c.nextUID(personUIDLast + 1)
	c.start()
	if _, err := os.Lstat(c.additions.path); c.resumed != nil || !errors.Is(err, os.ErrNotExist) || c.people.Known("anne") || c.admitted.awaitsCode("anne") || c.people.expected != "" {
		t.Fatalf("not dropped: %v, %v", c.resumed, err)
	}
	c.nextUID(next)
	if added, err := c.additions.Receive(t.Context(), c.addition(enrolledPerson(t, "paul2", "Paul", paulsCode, nil, nil), 1), c.now); err != nil || !added {
		t.Fatalf("the next one held back: added %v, %v", added, err)
	}
}

// A failure of the disk that may pass is not taken for a refusal: another
// document waits, and the one accepted is ended first.
func TestMDMAdditionFailureMayPass(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	c := enrolledComputer(t)
	paul := c.addition(enrolledPerson(t, "paul2", "Paul", paulsCode, nil, nil), 1)
	if err := os.Chmod(c.peopleDir, 0o500); err != nil {
		t.Fatal(err)
	}
	_, first := c.additions.Receive(t.Context(), c.addition(anne(t), 1), c.now)
	_, second := c.additions.Receive(t.Context(), paul, c.now)
	if err := os.Chmod(c.peopleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if first == nil || second == nil || c.people.Known("paul2") {
		t.Fatalf("failure hidden: %v, %v", first, second)
	}
	if _, err := os.Lstat(c.additions.path); err != nil {
		t.Fatalf("record dropped: %v", err)
	}
	if added, err := c.additions.Receive(t.Context(), paul, c.now); err != nil || !added || !c.people.Enrolled("anne") || !c.people.Enrolled("paul2") {
		t.Fatalf("not both ended: added %v, %v", added, err)
	}
}

func TestMDMAdditionFullComputer(t *testing.T) {
	c := enrolledComputer(t)
	for len(c.people.List()) < maxPersons {
		if _, err := c.people.Add("Personne"); err != nil {
			t.Fatal(err)
		}
	}
	c.refused("full", c.addition(anne(t), 1), errPersonsFull)
}

// The administration of the computer closed by the MDM: the addition does
// not depend on it, and her activation code alone lets her in.
func TestMDMAdditionAdministrationClosed(t *testing.T) {
	c := enrolledComputer(t)
	data, err := json.Marshal(policy.Computer{LocalAdministration: &policy.Setting[bool]{Value: false}})
	if err != nil {
		t.Fatal(err)
	}
	closed, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: policy.MDMComputer, Revision: 2, Document: data,
		Locks: map[string]policy.Lock{"localAdministration": policy.LockAll}}, c.mdm.Signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.policies.InstallMDM(c.anchor(), [][]byte{closed}, nil, c.now); err != nil || !c.policies.AdministrationClosed() {
		t.Fatalf("not closed: %v", err)
	}
	if added, err := c.additions.Receive(t.Context(), c.addition(anne(t), 1), c.now); err != nil || !added {
		t.Fatal(err)
	}
	c.start()
	c.admitted.protected = func() bool { return true }
	c.admitted.adminClosed = c.policies.AdministrationClosed
	c.admitted.checkAdmin = func(string) error { return nil }
	c.current = "anne"
	if err := c.admitted.Admit("code administrateur"); !errors.Is(err, errAdmissionClosed) || !c.admitted.Required() {
		t.Fatalf("let in by the administrator code: %v", err)
	}
	c.ready("administration closed")
}

// Cut at each step once accepted: the next start ends it, and until then
// she is not offered.
func TestMDMAdditionResumedAfterACut(t *testing.T) {
	steps := []struct {
		name string
		do   func(c *enrollingComputer, d *contract.PersonAddition) error
	}{
		{"record", func(c *enrollingComputer, d *contract.PersonAddition) error { return nil }},
		{"policy", func(c *enrollingComputer, d *contract.PersonAddition) error {
			_, err := c.policies.InstallMDM(c.anchor(), [][]byte{d.Policy}, nil, c.now)
			return err
		}},
		{"activation code", func(c *enrollingComputer, d *contract.PersonAddition) error {
			return c.admitted.SetActivationPrint("anne", d.Person.Activation[:])
		}},
		{"secrets", func(c *enrollingComputer, d *contract.PersonAddition) error {
			s := d.Person.Secrets
			return c.pending.AdoptEnrolled("anne", d.Person.Activation[:], s.Manifest, s.Nonce, s.Wrapped)
		}},
		{"person", func(c *enrollingComputer, d *contract.PersonAddition) error {
			return c.people.AddEnrolled("anne", "Anne", d.Digest[:])
		}},
	}
	for cut := range steps {
		for _, putAside := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, secrets put aside %v", steps[cut].name, putAside), func(t *testing.T) {
				c := enrolledComputer(t)
				raw := c.addition(anne(t), 1)
				d, err := contract.ReadPersonAddition(raw, c.anchor(), orgca.At{Now: c.now})
				if err != nil {
					t.Fatal(err)
				}
				record, _ := json.Marshal(additionRecord{Person: "anne", Document: raw, Accepted: c.now.Unix()})
				if err := writePending(c.additions.path, record); err != nil {
					t.Fatal(err)
				}
				for _, step := range steps[:cut+1] {
					if c.people.Known("anne") {
						t.Fatal("offered before the end")
					}
					if err := step.do(c, d); err != nil {
						t.Fatal(err)
					}
				}
				if putAside {
					// A start that could not end it.
					pending, err := openPendingImports(c.pendingDir, os.Getuid(), nil)
					if err != nil {
						t.Fatal(err)
					}
					if err := pending.ReconcilePeople(c.people.Known); err != nil {
						t.Fatal(err)
					}
				}
				c.start()
				if c.resumed != nil {
					t.Fatal(c.resumed)
				}
				c.start()
				c.ready("after the cut")
				if added, err := c.additions.Receive(t.Context(), raw, c.now); err != nil || added {
					t.Fatalf("received again: added %v, %v", added, err)
				}
			})
		}
	}
}

// A disk that refuses a step: the person is not offered, her place is kept
// against an addition here, and the same document ends it.
func TestMDMAdditionFailedStep(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	c := enrolledComputer(t)
	for len(c.people.List()) < maxPersons-1 {
		if _, err := c.people.Add("Personne"); err != nil {
			t.Fatal(err)
		}
	}
	raw := c.addition(anne(t), 1)
	if err := os.Chmod(c.peopleDir, 0o500); err != nil {
		t.Fatal(err)
	}
	added, err := c.additions.Receive(t.Context(), raw, c.now)
	if chmodErr := os.Chmod(c.peopleDir, 0o700); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	if err == nil || added || c.people.Known("anne") {
		t.Fatalf("added without being kept: %v", err)
	}
	if _, err := c.people.Add("Paul"); !errors.Is(err, errPersonsFull) {
		t.Fatalf("her place taken: %v", err)
	}
	if err := c.people.restoreImportedPerson("anne", "Anne"); err == nil {
		t.Fatal("her identifier taken")
	}
	if added, err := c.additions.Receive(t.Context(), raw, c.now); err != nil || !added || len(c.people.List()) != maxPersons {
		t.Fatalf("not ended: added %v, %v", added, err)
	}
}

// Accepted, then cut, its key revoked before the end: she is not added,
// and nothing that would let her in stays.
func TestMDMAdditionRevokedBeforeItsEnd(t *testing.T) {
	c := enrolledComputer(t)
	raw := c.addition(anne(t), 1)
	d, err := contract.ReadPersonAddition(raw, c.anchor(), orgca.At{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	record, _ := json.Marshal(additionRecord{Person: "anne", Document: raw, Accepted: c.now.Unix()})
	if err := writePending(c.additions.path, record); err != nil {
		t.Fatal(err)
	}
	if err := c.admitted.SetActivationPrint("anne", d.Person.Activation[:]); err != nil {
		t.Fatal(err)
	}
	if err := c.pending.AdoptEnrolled("anne", d.Person.Activation[:], d.Person.Secrets.Manifest, d.Person.Secrets.Nonce, d.Person.Secrets.Wrapped); err != nil {
		t.Fatal(err)
	}
	c.revoke()
	c.start()
	if _, err := os.Lstat(c.additions.path); c.resumed != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("not dropped: %v, %v", c.resumed, err)
	}
	if c.people.Known("anne") || c.admitted.awaitsCode("anne") || c.pending.Any() || c.people.expected != "" {
		t.Fatal("something of her kept")
	}
}

// A certificate that expires between the acceptance and the end, or a
// newer policy that came meanwhile, does not stop it; a damaged record is
// dropped.
func TestMDMAdditionRecord(t *testing.T) {
	c := enrolledComputer(t)
	raw := c.addition(anne(t), 1)
	record, _ := json.Marshal(additionRecord{Person: "anne", Document: raw, Accepted: c.now.Unix()})
	if err := writePending(c.additions.path, record); err != nil {
		t.Fatal(err)
	}
	newer := policy.Policy{USB: withoutUSB.USB, Camera: &policy.Setting[policy.Permission]{Value: false}}
	if _, err := c.policies.InstallMDM(c.anchor(), [][]byte{c.policyOf("poste-01", "anne", 2, newer)}, nil, c.now); err != nil {
		t.Fatal(err)
	}
	c.start()
	if c.policies.MDMRevision(policy.MDMPerson, "anne") != 2 {
		t.Fatal("newer policy lost")
	}
	c.ready("newer policy")

	c = enrolledComputer(t)
	accepted := c.now.Add(-2 * time.Hour)
	expired, err := c.mdm.Authority.NewSigner("MDM d’essai", accepted.Add(-time.Hour), accepted.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	c.mdm.Signer = expired
	raw, err = contract.NewPersonAddition(anne(t), c.policyOf("poste-01", "anne", 1, withoutUSB), expired, c.anchor(), orgca.At{Now: accepted})
	if err != nil {
		t.Fatal(err)
	}
	c.refused("expired", raw, contract.ErrInvalid)
	record, _ = json.Marshal(additionRecord{Person: "anne", Document: raw, Accepted: accepted.Unix()})
	if err := writePending(c.additions.path, record); err != nil {
		t.Fatal(err)
	}
	c.start()
	c.ready("expired since")

	for _, damaged := range []string{"{", `{"person":"../x","document":"","accepted":1}`} {
		if err := writePending(c.additions.path, []byte(damaged)); err != nil {
			t.Fatal(err)
		}
		c.start()
		if _, err := os.Lstat(c.additions.path); c.resumed != nil || !errors.Is(err, os.ErrNotExist) || len(c.people.List()) != 2 {
			t.Fatalf("damaged record: %v, %v", c.resumed, err)
		}
	}
}

// Once added, then removed before the record went: she does not come back.
func TestMDMAdditionRemovedStaysRemoved(t *testing.T) {
	c := enrolledComputer(t)
	raw := c.addition(anne(t), 1)
	if _, err := c.additions.Receive(t.Context(), raw, c.now); err != nil {
		t.Fatal(err)
	}
	if err := c.people.markRemoved("anne"); err != nil {
		t.Fatal(err)
	}
	record, _ := json.Marshal(additionRecord{Person: "anne", Document: raw, Accepted: c.now.Unix()})
	if err := writePending(c.additions.path, record); err != nil {
		t.Fatal(err)
	}
	c.start()
	if c.resumed != nil || c.people.Known("anne") {
		t.Fatalf("back: %v", c.resumed)
	}
}

// The lock of the imports held: the addition waits no longer than its
// context, and leaves the lock free.
func TestMDMAdditionWaitsWithinItsContext(t *testing.T) {
	c := enrolledComputer(t)
	var imports sync.Mutex
	c.additions.lock = &imports
	raw := c.addition(anne(t), 1)
	imports.Lock()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	refused := make(chan error, 1)
	go func() { _, err := c.additions.Receive(ctx, raw, c.now); refused <- err }()
	select {
	case err := <-refused:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting")
	}
	imports.Unlock()
	if _, err := c.additions.Receive(ctx, raw, c.now); !errors.Is(err, context.DeadlineExceeded) || c.people.Known("anne") {
		t.Fatalf("done past its context: %v", err)
	}
	if added, err := c.additions.Receive(t.Context(), raw, c.now); err != nil || !added {
		t.Fatalf("lock not given back: added %v, %v", added, err)
	}
}

// A record too large, a directory or a link is damaged as one that does not
// read: dropped, the target of the link untouched, and the next addition
// passes.
func TestMDMAdditionRecordNotAFile(t *testing.T) {
	for name, damage := range map[string]func(path, target string) error{
		"too large": func(path, _ string) error { return os.WriteFile(path, make([]byte, maxAdditionRecord+1), 0o600) },
		"directory": func(path, _ string) error { return os.MkdirAll(filepath.Join(path, "x"), 0o700) },
		"link":      func(path, target string) error { return os.Symlink(target, path) },
	} {
		t.Run(name, func(t *testing.T) {
			c := enrolledComputer(t)
			raw := c.addition(anne(t), 1)
			// The target would be a right record.
			target := filepath.Join(t.TempDir(), "target")
			record, _ := json.Marshal(additionRecord{Person: "anne", Document: raw, Accepted: c.now.Unix()})
			if err := os.WriteFile(target, record, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := damage(c.additions.path, target); err != nil {
				t.Fatal(err)
			}
			c.start()
			if _, err := os.Lstat(c.additions.path); c.resumed != nil || !errors.Is(err, os.ErrNotExist) || c.people.Known("anne") {
				t.Fatalf("not dropped: %v, %v", c.resumed, err)
			}
			if kept, err := os.ReadFile(target); err != nil || !reflect.DeepEqual(kept, record) {
				t.Fatal("target of the link touched")
			}
			if added, err := c.additions.Receive(t.Context(), raw, c.now); err != nil || !added {
				t.Fatalf("the next one: added %v, %v", added, err)
			}
		})
	}
}

// What a cut addition prepared goes with its damaged record; the code of a
// person here and an import put aside for a repair stay.
func TestMDMAdditionDamagedRecordLeavesNothing(t *testing.T) {
	for _, person := range []string{"", "anne2", "lucie", "f00d"} {
		t.Run("record="+person, func(t *testing.T) {
			testDamagedAddition(t, person)
		})
	}
}

func testDamagedAddition(t *testing.T, person string) {
	for _, putAside := range []bool{false, true} {
		c := enrolledComputer(t)
		document := c.addition(anne(t), 1)
		d, err := contract.ReadPersonAddition(document, c.anchor(), orgca.At{Now: c.now})
		if err != nil {
			t.Fatal(err)
		}
		s := d.Person.Secrets
		for id, bound := range map[string]string{"anne": "anne", "f00d": "beef"} {
			if err := c.pending.AdoptEnrolled(id, d.Person.Activation[:], s.Manifest, s.Nonce, s.Wrapped); err != nil {
				t.Fatal(err)
			}
			if bound != id {
				// As an import adopts it: bound to the key of its export.
				ticket := c.pending.entries[id].ticket
				ticket.Bound = bound
				raw, _ := json.Marshal(ticket)
				if err := writePending(filepath.Join(c.pendingDir, id, "activation.json"), raw); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := c.admitted.SetActivationPrint("anne", d.Person.Activation[:]); err != nil {
			t.Fatal(err)
		}
		if putAside {
			if err := c.pending.ReconcilePeople(c.people.Known); err != nil {
				t.Fatal(err)
			}
		}
		record := []byte("{")
		if person != "" {
			record, err = json.Marshal(additionRecord{Person: person, Document: document, Accepted: c.now.Unix()})
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := writePending(c.additions.path, record); err != nil {
			t.Fatal(err)
		}
		c.start()
		if c.resumed != nil || c.people.Known("anne") || c.admitted.awaitsCode("anne") || !c.admitted.awaitsCode("lucie") {
			t.Fatalf("put aside %v: codes waited for: %v", putAside, c.resumed)
		}
		left, err := os.ReadDir(c.pendingDir)
		if err != nil || len(left) != 1 || left[0].Name() != ".orphan-f00d" || c.pending.quarantined.Load() != 1 {
			t.Fatalf("put aside %v: left %v, %v", putAside, left, err)
		}
	}
}

// leafOf is the certificate of the key of signer.
func leafOf(t *testing.T, signer orgca.Signer) *x509.Certificate {
	t.Helper()
	leaf, err := x509.ParseCertificate(signer.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}
