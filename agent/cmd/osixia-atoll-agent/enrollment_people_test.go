package main

import (
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/enrollment"
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/transferstate"
	contract "github.com/osixia/atoll/contracts/enrollment"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// The people of an enrollment response (ARCHITECTURE.md 6.0, 6.0.1): made
// on our ISO, each ready for her first start, her secrets waiting sealed
// under her activation code, opened by it alone.

const (
	luciesCode = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ01"
	paulsCode  = "1234-5678-9ABC-DEFG-HJKM-NPQR"
)

// enrollingComputer is a new computer of our ISO whose kept organization
// file names an MDM, its enrollment begun: everything a start opens again
// from dir.
type enrollingComputer struct {
	t                                      *testing.T
	now                                    time.Time
	mdm                                    *orgcatest.Org
	org                                    []byte
	agentDir, organizationDir, policiesDir string
	peopleDir, admissionsPath, pendingDir  string
	policies                               *policystore.Store
	people                                 *persons
	admitted                               *admissions
	pending                                *pendingImports
	o                                      *enrollment.Offline
	additions                              *personAdditions
	resumed                                error
	current                                string
	// exchange is the exchange key of the MDM.
	exchange hpke.PrivateKey
	// others have a policy in the response, beside Lucie and Paul.
	others []string
}

func newEnrollingComputer(t *testing.T) *enrollingComputer {
	t.Helper()
	former := enrollmentTPM
	enrollmentTPM = ""
	t.Cleanup(func() { enrollmentTPM = former })
	now := time.Now()
	mdmOrg := orgcatest.New()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, key)
	if err != nil {
		t.Fatal(err)
	}
	org, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: mdmOrg.Authorities(), Mdm: &enrollmentv1.Mdm{
		Origin: "https://mdm.example.org", EncryptionKey: encryption.PublicKey().Bytes(), ExchangeKey: exchange.PublicKey().Bytes(), TlsAuthorityDer: der,
	}}, mdmOrg.Signer, now)
	if err != nil {
		t.Fatal(err)
	}
	c := &enrollingComputer{t: t, now: now, mdm: mdmOrg, org: org, exchange: exchange, agentDir: t.TempDir(), organizationDir: t.TempDir(), policiesDir: t.TempDir(), peopleDir: t.TempDir()}
	if err := os.Chmod(c.agentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	c.admissionsPath, c.pendingDir = filepath.Join(c.agentDir, "admissions.json"), filepath.Join(c.agentDir, "imports")
	if err := os.WriteFile(filepath.Join(c.organizationDir, orgfile.Name), org, 0o600); err != nil {
		t.Fatal(err)
	}
	c.start()
	if c.o.Phase() != enrollment.PhasePending {
		t.Fatal("enrollment not begun")
	}
	return c
}

// start opens everything again from the disk, in the order of
// osixia-atoll-agent: the enrollment ends an application cut before.
func (c *enrollingComputer) start() {
	t := c.t
	t.Helper()
	var err error
	if c.policies, err = policystore.Open(c.policiesDir); err != nil {
		t.Fatal(err)
	}
	if c.people, err = openPersonsWith(filepath.Join(c.peopleDir, "persons.json"), filepath.Join(c.peopleDir, "next"), func() string { return "boot" }, time.Now); err != nil {
		t.Fatal(err)
	}
	if c.admitted, err = openAdmissions(c.admissionsPath, func() string { return c.current }, func() bool { return false }, func(string) error { return errAdmissionWrong }); err != nil {
		t.Fatal(err)
	}
	if c.pending, err = openPendingImports(c.pendingDir, os.Getuid(), nil); err != nil {
		t.Fatal(err)
	}
	if err := c.people.GiveAccounts(func(string, int) {}); err != nil {
		t.Fatal(err)
	}
	c.o = openOfflineEnrollment(context.Background(), c.agentDir, c.organizationDir, enrolledPeople{c.policies, true, c.people, c.admitted, c.pending}, c.people.New() && !c.policies.Managed(), true)
	if c.o == nil {
		t.Fatal("enrollment not opened")
	}
	c.additions = &personAdditions{enrolledPeople: enrolledPeople{c.policies, true, c.people, c.admitted, c.pending}, policies: c.policies, path: filepath.Join(c.agentDir, additionName)}
	c.resumed = c.additions.Resume(context.Background())
	if err := c.pending.ReconcilePeople(c.people.Known); err != nil {
		t.Fatal(err)
	}
	c.admitted.pendingExists, c.admitted.pendingNeeds = c.pending.Exists, c.pending.NeedsCode
	c.admitted.pendingConfirm, c.admitted.pendingRelock = c.pending.Confirm, c.pending.Relock
	c.admitted.pendingUnlock, c.admitted.pendingAdminUnlock = c.pending.Unlock, c.pending.UnlockByAdministrator
}

// signedByHand is the policy of person, signed as the MDM would, without
// the checks of policy.SignMDM.
func (c *enrollingComputer) signedByHand(person string) []byte {
	c.t.Helper()
	payload, err := json.Marshal(policy.MDMDocument{Computer: "poste-01", Kind: policy.MDMPerson, Person: person, Revision: 1, Document: []byte(`{}`)})
	if err != nil {
		c.t.Fatal(err)
	}
	raw, err := json.Marshal(map[string][]byte{"payload": payload, "certificate": c.mdm.Signer.Certificate,
		"signature": ed25519.Sign(c.mdm.Signer.Key, append([]byte("osixia-atoll mdm document v1\x00"), payload...))})
	if err != nil {
		c.t.Fatal(err)
	}
	return raw
}

// response is the response of the MDM to the request of c, with people.
func (c *enrollingComputer) response(people ...*enrollmentv1.EnrolledPerson) []byte {
	t := c.t
	t.Helper()
	_, request, err := c.o.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	sign := func(kind, person string, document any) []byte {
		data, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: kind, Person: person, Revision: 1, Document: data}, c.mdm.Signer)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	documents := [][]byte{
		sign(policy.MDMOrganization, "", policy.Organization{}),
		sign(policy.MDMComputer, "", policy.Computer{}),
		sign(policy.MDMPerson, "lucie", policy.Policy{USB: &policy.Setting[policy.Permission]{Value: false}}),
		sign(policy.MDMPerson, "paul", policy.Policy{}),
	}
	for _, person := range c.others {
		documents = append(documents, c.signedByHand(person))
	}
	config, err := proto.MarshalOptions{Deterministic: true}.Marshal(&enrollmentv1.InitialConfiguration{Computer: "poste-01", Documents: documents, People: people})
	if err != nil {
		t.Fatal(err)
	}
	response, err := contract.NewResponse(request, sha256.Sum256(c.org), c.mdm.Signer, c.mdm.Authorities(), nil, 1, "ATOLL-1", config, c.now, c.now.Add(time.Hour))
	if err == nil {
		return response
	}
	// One the MDM would not make, made as it would be.
	envelope, req := new(enrollmentv1.SignedEnrollment), new(enrollmentv1.EnrollmentRequest)
	if err := proto.Unmarshal(request, envelope); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(envelope.Payload, req); err != nil {
		t.Fatal(err)
	}
	public, err := orgfile.KEM.NewPublicKey(req.DeviceEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(request)
	const domain = "osixia-atoll enrollment response v1\x00"
	sealed, err := hpke.Seal(public, hpke.HKDFSHA256(), hpke.AES256GCM(), append([]byte(domain), digest[:]...), config)
	if err != nil {
		t.Fatal(err)
	}
	encoding := proto.MarshalOptions{Deterministic: true}
	payload, err := encoding.Marshal(&enrollmentv1.EnrollmentResponse{RequestDigest: digest[:], Revision: 1, InventoryId: "ATOLL-1", ExpiresUnix: c.now.Add(time.Hour).Unix(), EncryptedConfiguration: sealed})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := encoding.Marshal(&enrollmentv1.SignedEnrollment{Payload: payload, Signature: ed25519.Sign(c.mdm.Signer.Key, append([]byte(domain), payload...)), Certificate: c.mdm.Signer.Certificate})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// secretsOfLucie are her settings that hold secrets: a private network,
// an 802.1X account and the token of a catalog.
func secretsOfLucie(t *testing.T) (transferstate.State, []string) {
	t.Helper()
	network, err := proto.Marshal(&agentv1.StoredState{Vpns: []*agentv1.Vpn{{Id: "v1", Name: "Bureau", PrivateKey: "secret-privé"}}})
	if err != nil {
		t.Fatal(err)
	}
	wifi, err := proto.Marshal(&netvmv1.Config{Connections: []*netvmv1.Connection{{Id: "w1", Ssid: []byte("Maison"),
		Enterprise: &netvmv1.Enterprise{Identity: "lucie", Password: "secret-8021x"}}}})
	if err != nil {
		t.Fatal(err)
	}
	state := transferstate.State{
		"network-state.pb":               network,
		"wifi.pb":                        wifi,
		transferstate.GivenCatalogTokens: []byte(`{"https://catalog.example.org/":"jeton-secret"}`),
	}
	secrets, err := state.Secrets()
	if err != nil {
		t.Fatal(err)
	}
	return state, slices.Sorted(func(yield func(string) bool) {
		for key := range secrets {
			if !yield(key) {
				return
			}
		}
	})
}

func enrolledPerson(t *testing.T, id, name, code string, state transferstate.State, secrets []string) *enrollmentv1.EnrolledPerson {
	t.Helper()
	print, ok := contract.ActivationPrint(code)
	if !ok {
		t.Fatal("activation code")
	}
	p := &enrollmentv1.EnrolledPerson{Id: id, Name: name, ActivationCode: print[:]}
	if state != nil {
		s, err := contract.SealSecrets(id, code, state, secrets)
		if err != nil {
			t.Fatal(err)
		}
		p.Secrets = s
	}
	return p
}

// opened is what her code opened of the secrets of id.
func (c *enrollingComputer) opened(id string) transferstate.State {
	c.pending.mu.Lock()
	defer c.pending.mu.Unlock()
	e := c.pending.entries[id]
	if e == nil || e.opened == nil {
		return nil
	}
	return e.opened.Archive.People[0].Agent
}

func TestEnrollmentMakesItsPeople(t *testing.T) {
	c := newEnrollingComputer(t)
	unnamed := c.people.Default()
	state, secrets := secretsOfLucie(t)
	response := c.response(enrolledPerson(t, "lucie", "Lucie", luciesCode, state, secrets), enrolledPerson(t, "paul", "Paul", paulsCode, nil, nil))
	if err := c.o.Respond(context.Background(), response); err != nil {
		t.Fatal(err)
	}
	// Made under the identifiers of the MDM, with their policy, in place of
	// the unnamed person; the computer still new until one starts.
	if !c.people.Enrolled("lucie") || !c.people.Enrolled("paul") || c.people.Known(unnamed) || !c.people.New() {
		t.Fatalf("people: %+v", c.people.List())
	}
	// The unnamed person gone, no one chosen: the screen says the computer
	// ready until it is turned off.
	if v := enrollmentScreen.view(c.o, c.people.New); c.people.Current() != "" || v == nil || v.Step != agentv1.EnrollmentStep_ENROLLMENT_STEP_READY {
		t.Fatalf("screen after the response: %v, person %q", v, c.people.Current())
	}
	if p := c.policies.Effective("lucie"); p.USB == nil || p.USB.Value {
		t.Fatal("policy of the person not hers")
	}
	// Nothing of her secrets in clear on the disk.
	filepath.Walk(c.agentDir, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			raw, _ := os.ReadFile(path)
			for _, secret := range []string{"secret-privé", "secret-8021x", "jeton-secret", "catalog.example.org"} {
				if strings.Contains(string(raw), secret) {
					t.Errorf("%s in clear in %s", secret, path)
				}
			}
		}
		return nil
	})

	// At the next start, nothing again.
	c.start()
	if c.o.Phase() != enrollment.PhaseApplied || len(c.people.List()) != 2 {
		t.Fatalf("again at the next start: %+v", c.people.List())
	}

	// Lucie: her code alone lets her in and opens her secrets.
	c.current = "lucie"
	if !c.admitted.Required() || !c.pending.Sealed("lucie") {
		t.Fatal("Lucie let in without her code")
	}
	if err := c.admitted.Admit(paulsCode); !errors.Is(err, errAdmissionWrong) || c.opened("lucie") != nil {
		t.Fatalf("another code: %v", err)
	}
	if err := c.admitted.Admit(luciesCode); err != nil {
		t.Fatal(err)
	}
	if c.admitted.Required() {
		t.Fatal("Lucie still waits")
	}
	got := c.opened("lucie")
	for name, raw := range state {
		if string(got[name]) != string(raw) {
			t.Fatalf("%s not opened as sealed", name)
		}
	}

	// Paul, without secrets: his code is asked all the same, on a computer
	// without code of the administrator.
	c.current = "paul"
	if !c.admitted.Required() || !c.admitted.State().Required {
		t.Fatal("Paul let in without his code")
	}
	if err := c.admitted.Admit(""); !errors.Is(err, errAdmissionCode) {
		t.Fatalf("without code: %v", err)
	}
	if err := c.admitted.Admit(luciesCode); !errors.Is(err, errAdmissionWrong) {
		t.Fatalf("another code: %v", err)
	}
	if err := c.admitted.Admit(paulsCode); err != nil {
		t.Fatal(err)
	}
}

// A response that does not hold is refused before anything is kept;
// one without anyone too: the unnamed place of a new computer stays
// without being taken by whoever starts it first.
func TestEnrollmentRefusesItsPeople(t *testing.T) {
	state, secrets := secretsOfLucie(t)
	unreadable := enrolledPerson(t, "lucie", "Lucie", luciesCode, state, secrets)
	unreadable.Secrets.Manifest = []byte("{}")
	tooLarge := enrolledPerson(t, "lucie", "Lucie", luciesCode, state, secrets)
	tooLarge.Secrets.Manifest = make([]byte, contract.MaxConfiguration)
	for name, people := range map[string][]*enrollmentv1.EnrolledPerson{
		"twice":              {enrolledPerson(t, "lucie", "Lucie", luciesCode, nil, nil), enrolledPerson(t, "lucie", "Lucie", paulsCode, nil, nil)},
		"without policy":     {enrolledPerson(t, "anne", "Anne", luciesCode, nil, nil)},
		"unreadable secrets": {unreadable},
		"too large":          {tooLarge},
		"without anyone":     nil,
	} {
		t.Run(name, func(t *testing.T) {
			c := newEnrollingComputer(t)
			unnamed := c.people.Default()
			if err := c.o.Respond(context.Background(), c.response(people...)); !errors.Is(err, enrollment.ErrResponse) {
				t.Fatalf("accepted: %v", err)
			}
			if c.o.Phase() != enrollment.PhasePending || c.policies.Managed() || !c.people.Known(unnamed) || len(c.people.List()) != 1 || c.pending.Any() {
				t.Fatal("something of the response kept")
			}
		})
	}
}

// Secrets well formed that her code does not open, or too large once
// opened, are refused when she types it: she is not let in.
func TestEnrollmentSecretsRefusedAtFirstStart(t *testing.T) {
	state, secrets := secretsOfLucie(t)
	// Sealed under another code than the one whose print is given.
	other := enrolledPerson(t, "lucie", "Lucie", paulsCode, state, secrets)
	print, _ := contract.ActivationPrint(luciesCode)
	other.ActivationCode = print[:]
	large := transferstate.State{"archipelagos.pb": make([]byte, transferstate.MaxBytes+1)}
	for name, person := range map[string]*enrollmentv1.EnrolledPerson{
		"sealed under another code": other,
		"too large":                 enrolledPerson(t, "lucie", "Lucie", luciesCode, large, nil),
		"secrets not those listed":  enrolledPerson(t, "lucie", "Lucie", luciesCode, state, secrets[1:]),
	} {
		t.Run(name, func(t *testing.T) {
			c := newEnrollingComputer(t)
			if err := c.o.Respond(context.Background(), c.response(person)); err != nil {
				t.Fatal(err)
			}
			c.current = "lucie"
			if err := c.admitted.Admit(luciesCode); err == nil || c.opened("lucie") != nil {
				t.Fatalf("let in: %v", err)
			}
			if !c.admitted.Required() {
				t.Fatal("let in")
			}
		})
	}
}

// Cut during the application, before a person is added: the next start
// ends it, without making her twice, her secrets replaced if they were
// put aside meanwhile.
func TestEnrollmentPeopleResumedAfterACut(t *testing.T) {
	for _, reconciled := range []bool{false, true} {
		c := newEnrollingComputer(t)
		state, secrets := secretsOfLucie(t)
		response := c.response(enrolledPerson(t, "lucie", "Lucie", luciesCode, state, secrets), enrolledPerson(t, "paul", "Paul", paulsCode, nil, nil))
		// The people cannot be written: cut once her secrets are waiting.
		if err := os.Chmod(c.peopleDir, 0o500); err != nil {
			t.Fatal(err)
		}
		if err := c.o.Respond(context.Background(), response); err == nil {
			t.Fatal("applied without its people")
		}
		if err := os.Chmod(c.peopleDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if c.o.Phase() != enrollment.PhaseAccepted || c.people.Known("lucie") || !c.pending.Exists("lucie") {
			t.Fatal("not cut where expected")
		}
		if reconciled {
			// A start that could not end it put her secrets aside.
			pending, err := openPendingImports(c.pendingDir, os.Getuid(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := pending.ReconcilePeople(c.people.Known); err != nil || pending.Exists("lucie") || pending.quarantined.Load() != 1 {
				t.Fatalf("not put aside: %v", err)
			}
		}
		c.start()
		if c.o.Phase() != enrollment.PhaseApplied || !c.people.Enrolled("lucie") || !c.people.Enrolled("paul") || len(c.people.List()) != 2 || !c.pending.Exists("lucie") || c.pending.quarantined.Load() != 0 {
			t.Fatalf("not ended at the start (reconciled %v): %+v", reconciled, c.people.List())
		}
		c.current = "lucie"
		if err := c.admitted.Admit(luciesCode); err != nil || c.opened("lucie") == nil {
			t.Fatalf("her code (reconciled %v): %v", reconciled, err)
		}
	}
}

// What contracts/enrollment seals is an export made with an activation
// code as policybundle reads it.
func TestSealedSecretsArePolicyBundles(t *testing.T) {
	state, secrets := secretsOfLucie(t)
	s, err := contract.SealSecrets("lucie", luciesCode, state, secrets)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := normalRecoveryCode(luciesCode)
	aead, err := activationAEAD("lucie", code)
	if err != nil {
		t.Fatal(err)
	}
	part, err := aead.Open(nil, s.Nonce, s.Wrapped, []byte("lucie"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := policybundle.Open(s.Manifest, string(part))
	if err != nil || len(b.Archive.People) != 1 || b.Archive.People[0].Key != "lucie" || !slices.Equal(b.Archive.People[0].Secrets, secrets) || !b.GeneratedCode {
		t.Fatalf("not an export: %v", err)
	}
	if print, _ := contract.ActivationPrint(luciesCode); print != sha256.Sum256([]byte(code)) {
		t.Fatal("print not that of an admission")
	}
}

// The identifier of a person names her account on our ISO: at the bound she
// is enrolled, past it the whole response is refused, nothing written, and
// a right one still passes.
func TestEnrollmentPersonIDBound(t *testing.T) {
	c := newEnrollingComputer(t)
	long, longer := strings.Repeat("a", policy.MaxPersonID), strings.Repeat("a", policy.MaxPersonID+1)
	c.others = []string{long, longer}
	before := c.kept()
	if err := c.o.Respond(t.Context(), c.response(enrolledPerson(t, longer, "Anne", annesCode, nil, nil))); !errors.Is(err, enrollment.ErrResponse) {
		t.Fatalf("%d characters: %v", len(longer), err)
	}
	if !reflect.DeepEqual(before, c.kept()) || c.o.Phase() != enrollment.PhasePending || c.policies.Managed() {
		t.Fatal("something written by a response refused")
	}
	c.others = []string{long}
	if err := c.o.Respond(t.Context(), c.response(enrolledPerson(t, long, "Anne", annesCode, nil, nil))); err != nil {
		t.Fatalf("%d characters: %v", len(long), err)
	}
	c.start()
	if !c.people.Enrolled(long) || c.people.Account(long) == 0 || c.o.Phase() != enrollment.PhaseApplied {
		t.Fatal("not enrolled whole")
	}
}

// fullResponse is a response with as many people as a computer keeps, one
// of them with secrets, and more past it.
func (c *enrollingComputer) fullResponse(more int) []byte {
	c.t.Helper()
	state, secrets := secretsOfLucie(c.t)
	people := []*enrollmentv1.EnrolledPerson{
		enrolledPerson(c.t, "lucie", "Lucie", luciesCode, state, secrets),
		enrolledPerson(c.t, "paul", "Paul", paulsCode, nil, nil),
	}
	c.others = nil
	for i := len(people); i < maxPersons+more; i++ {
		id := fmt.Sprintf("personne%d", i)
		c.others = append(c.others, id)
		people = append(people, enrolledPerson(c.t, id, fmt.Sprintf("Personne %d", i), annesCode, nil, nil))
	}
	return c.response(people...)
}

// enrolledWhole checks that the people of fullResponse are there alone,
// each closed by her code, with an account of her own.
func (c *enrollingComputer) enrolledWhole(when string) {
	c.t.Helper()
	uids := map[int]bool{}
	for _, id := range append([]string{"lucie", "paul"}, c.others...) {
		uid := c.people.Account(id)
		if !c.people.Enrolled(id) || uid == 0 || uids[uid] {
			c.t.Fatalf("%s: %s not whole, account %d", when, id, uid)
		}
		uids[uid] = true
		if e := c.admitted.f.People[id]; e == nil || len(e.Code) == 0 || e.Admitted {
			c.t.Fatalf("%s: %s not closed by her code", when, id)
		}
	}
	if n := len(c.people.List()); n != maxPersons || len(c.admitted.f.People) != maxPersons || !c.people.New() || !c.pending.Exists("lucie") || c.pending.quarantined.Load() != 0 {
		c.t.Fatalf("%s: %d people, %d admissions, %d data put aside", when, n, len(c.admitted.f.People), c.pending.quarantined.Load())
	}
	if c.o.Phase() != enrollment.PhaseApplied {
		c.t.Fatalf("%s: enrollment not ended", when)
	}
}

// The unnamed person, replaced, takes no place: an enrollment gives as many
// people as a computer keeps, one more is refused, nothing written.
func TestEnrollmentFillsTheComputer(t *testing.T) {
	c := newEnrollingComputer(t)
	unnamed := c.people.Default()
	refused := c.fullResponse(1)
	before := c.kept()
	if err := c.o.Respond(t.Context(), refused); !errors.Is(err, enrollment.ErrResponse) {
		t.Fatalf("one more: %v", err)
	}
	if !reflect.DeepEqual(before, c.kept()) || c.people.Default() != unnamed || c.o.Phase() != enrollment.PhasePending {
		t.Fatal("something written by a response refused")
	}
	if err := c.o.Respond(t.Context(), c.fullResponse(0)); err != nil {
		t.Fatal(err)
	}
	c.enrolledWhole("enrolled")
	if !c.people.WasRemoved(unnamed) || c.people.removedAccount(unnamed) == 0 || c.people.Current() != "" {
		t.Fatal("the unnamed person not replaced")
	}
	c.start()
	c.enrolledWhole("started again")
}

// cutEnrollment is enrolledPeople, cut once its documents are installed and
// n people prepared.
type cutEnrollment struct {
	enrolledPeople
	n int
}

func (e cutEnrollment) Apply(ctx context.Context, r *enrollmentv1.EnrollmentResponse, c *contract.Configuration) error {
	if err := enrollment.InstallDocuments(e.documents).Apply(ctx, r, c); err != nil {
		return err
	}
	for _, p := range c.People[:e.n] {
		if err := e.prepare(p); err != nil {
			return err
		}
	}
	panic(errCut)
}

// Cut at any step, the unnamed person stays alone until all the people take
// her place at once; the next start ends it.
func TestEnrollmentFillsTheComputerCut(t *testing.T) {
	for _, step := range []struct {
		name     string
		prepared int // before the cut; -1 for one once they are there
	}{{"documents", 0}, {"first person", 1}, {"middle", maxPersons / 2}, {"before the write", maxPersons}, {"once there", -1}} {
		t.Run(step.name, func(t *testing.T) {
			c := newEnrollingComputer(t)
			unnamed := c.people.Default()
			response := c.fullResponse(0)
			if step.prepared < 0 {
				c.people.published = func(string, int) { panic(errCut) }
			} else {
				c.o = openOfflineEnrollment(t.Context(), c.agentDir, c.organizationDir, cutEnrollment{enrolledPeople{c.policies, true, c.people, c.admitted, c.pending}, step.prepared}, true, true)
			}
			cutBy(t, func() error { return c.o.Respond(t.Context(), response) })
			people, err := openPersons(filepath.Join(c.peopleDir, "persons.json"))
			if err != nil {
				t.Fatal(err)
			}
			if there := len(people.List()); step.prepared < 0 && (there != maxPersons || people.Known(unnamed)) || step.prepared >= 0 && (there != 1 || people.Default() != unnamed) {
				t.Fatalf("%d people after the cut", there)
			}
			c.start()
			c.enrolledWhole("ended")
			c.start()
			c.enrolledWhole("started again")
		})
	}
}
