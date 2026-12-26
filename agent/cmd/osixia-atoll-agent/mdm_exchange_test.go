package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/mdmjournal"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policystore"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	mdmexchangev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmexchange/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/mdmexchange"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

const (
	firstMDM = "https://mdm.example.org"
	otherMDM = "https://mdm2.example.org"
)

// fakeMDM is an MDM in memory at one address: it opens the messages with
// its key, holds their number, and answers as answer says.
type fakeMDM struct {
	key    hpke.PrivateKey
	number uint64
	got    []*mdmexchangev1.Exchange
	state  *mdmreportv1.DeviceState
	// answer completes an answer DONE, its number set.
	answer func(e *mdmexchangev1.Exchange, a *mdmexchangev1.Answer)
	// fail is the error of the transport; lost, that of the answer alone.
	fail, lost error
	// garbled: an answer that does not open.
	garbled bool
}

// fakeWeb is the transport to the MDMs of a test, by their address.
type fakeWeb struct {
	mu   sync.Mutex
	t    *testing.T
	c    *enrollingComputer
	mdms map[string]*fakeMDM
}

func (w *fakeWeb) Exchange(ctx context.Context, origin string, authority []byte, certificate func(*ecdsa.PublicKey) ([]byte, error), sealed []byte) ([]byte, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m := w.mdms[origin]
	if m == nil {
		return nil, errMDMUnreachable
	}
	if m.fail != nil {
		return nil, m.fail
	}
	id, err := w.c.o.Identity()
	if err != nil {
		return nil, err
	}
	device := id.Signer.Public().(*ecdsa.PublicKey)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	link := mdmexchange.Link{Origin: origin, Computer: "poste-01"}
	der, err := certificate(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	if l, err := mdmexchange.CheckCertificate(der, time.Now(), func(mdmexchange.Link) (*ecdsa.PublicKey, error) { return device, nil }); err != nil || l != link || len(authority) == 0 {
		w.t.Errorf("certificate: %v %v", l, err)
	}
	r, err := mdmexchange.Open(link, m.key, device, sealed)
	if err != nil {
		return nil, errMDMRefused
	}
	e := r.Exchange
	m.got = append(m.got, e)
	m.state = new(mdmreportv1.DeviceState)
	if err := proto.Unmarshal(e.State, m.state); err != nil {
		w.t.Error(err)
	}
	m.number = max(m.number, e.Number)
	a := &mdmexchangev1.Answer{Outcome: mdmexchangev1.Outcome_OUTCOME_DONE, Number: m.number}
	if m.answer != nil {
		m.answer(e, a)
	}
	raw, err := r.Seal(a)
	if err != nil {
		w.t.Fatal(err)
	}
	if m.garbled {
		raw[0] ^= 1
	}
	if m.lost != nil {
		return nil, m.lost
	}
	return raw, nil
}

// numbers are those received, which only ever go up.
func (m *fakeMDM) numbers() (n []uint64) {
	for _, e := range m.got {
		n = append(n, e.Number)
	}
	return n
}

type exchangeTest struct {
	*enrollingComputer
	web      *fakeWeb
	mdm      *fakeMDM
	client   *mdmClient
	erased   []envlist.Erased
	applied  func()
	searches int
}

// exchanging is a computer enrolled with Lucie, its client and its MDM.
func exchanging(t *testing.T) *exchangeTest {
	t.Helper()
	x := &exchangeTest{enrollingComputer: enrolledComputer(t), applied: func() {}}
	x.mdm = &fakeMDM{key: x.exchange}
	x.web = &fakeWeb{t: t, c: x.enrollingComputer, mdms: map[string]*fakeMDM{firstMDM: x.mdm}}
	x.restart()
	return x
}

// restart is the agent started again: only what the disk keeps is left.
func (x *exchangeTest) restart() {
	x.t.Helper()
	x.start()
	code, _ := lockoutAdmin(x.t, x.agentDir, &fakeLockout{})
	code.mdmKey = func() []byte { return mdmEncryptionKey(x.policies, x.organizationDir) }
	x.client = openMDMClient(&mdmClient{transport: x.web, policies: x.policies, organizationDir: x.organizationDir,
		path: filepath.Join(x.agentDir, mdmExchangeName), identity: x.o.Identity,
		sources: mdmStateSources{iso: true, policies: x.policies, people: x.people, islets: func() []envlist.Entry { return nil },
			erased: func() []envlist.Erased { return x.erased }, adminCode: func() bool { return code.administrator.State().Protected },
			seal: withData(x.t, 1), firmware: factsFirmware(x.t, "2"), osRelease: filepath.Join(x.agentDir, "none"),
			bootID: func() string { return testBootID }, disk: x.agentDir, now: time.Now},
		erasedGiven: func(given []envlist.Erased) error {
			x.erased = x.erased[len(given):]
			return nil
		},
		code: code, additions: x.additions, applied: func() { x.applied() }, searchUpdates: func() { x.searches++ }})
}

func (x *exchangeTest) sync(want error) {
	x.t.Helper()
	if err := x.client.sync(x.t.Context()); !errors.Is(err, want) || want == nil && err != nil {
		x.t.Fatalf("exchange: %v, not %v", err, want)
	}
}

func (x *exchangeTest) document(kind string, revision uint64, document any) []byte {
	x.t.Helper()
	data, err := json.Marshal(document)
	if err != nil {
		x.t.Fatal(err)
	}
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: kind, Revision: revision, Document: data}, x.enrollingComputer.mdm.Signer)
	if err != nil {
		x.t.Fatal(err)
	}
	return raw
}

// file is an organization file naming the MDM at origin, with the exchange
// key of m.
func (x *exchangeTest) file(origin string, m *fakeMDM, signer orgca.Signer) []byte {
	x.t.Helper()
	f, err := orgfile.Read(x.org, time.Time{})
	if err != nil {
		x.t.Fatal(err)
	}
	raw, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: x.enrollingComputer.mdm.Authorities(), Mdm: &enrollmentv1.Mdm{
		Origin: origin, EncryptionKey: f.Mdm.EncryptionKey, ExchangeKey: m.key.PublicKey().Bytes(), TlsAuthorityDer: f.Mdm.TlsAuthorityDer,
	}}, signer, x.now)
	if err != nil {
		x.t.Fatal(err)
	}
	return raw
}

func newFakeMDM(t *testing.T) *fakeMDM {
	t.Helper()
	key, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return &fakeMDM{key: key}
}

// gives makes m give file while the computer does not follow it, and
// documents while it does not have the revision of the computer.
func (m *fakeMDM) gives(file []byte, revision uint64, documents ...[]byte) {
	print := sha256.Sum256(file)
	m.answer = func(e *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
		if file != nil && !bytes.Equal(e.OrganizationFile, print[:]) {
			a.OrganizationFile = file
		}
		if m.state.ComputerRevision < revision {
			a.Documents = documents
		}
	}
}

func (x *exchangeTest) refusals() []mdmRefusal { return x.client.kept.Refusals }

// A document applied is told in a second exchange, once; nothing new, one
// exchange alone. The interval the MDM gives is bounded.
func TestMDMExchange(t *testing.T) {
	x := exchanging(t)
	x.erased = []envlist.Erased{{Person: "lucie", Instance: "web", ErasedUnix: 1}}
	applied := 0
	x.applied = func() { applied++ }
	x.mdm.gives(nil, 2, x.document(policy.MDMComputer, 2, policy.Computer{}))
	x.sync(nil)
	if !slices.Equal(x.mdm.numbers(), []uint64{1, 2}) || x.mdm.state.ComputerRevision != 2 || applied != 1 || len(x.erased) != 0 {
		t.Fatalf("%v %v %d %v", x.mdm.numbers(), x.mdm.state, applied, x.erased)
	}
	x.sync(nil)
	if len(x.mdm.got) != 3 || x.mdm.state.LastExchangeUnix == 0 || x.client.Status().Last.IsZero() {
		t.Fatalf("nothing new: %v", x.mdm.numbers())
	}
	for seconds, want := range map[uint32]time.Duration{0: mdmInterval, 1: mdmMinInterval, 7200: 2 * time.Hour, 1 << 31: mdmMaxInterval} {
		x.mdm.answer = func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
			a.NextSeconds, a.SearchUpdates = seconds, true
		}
		x.sync(nil)
		if x.client.interval != want {
			t.Errorf("%d s: %v", seconds, x.client.interval)
		}
	}
	if x.searches != 4 {
		t.Errorf("%d searches", x.searches)
	}
}

// An MDM that always gives the same thing, or always a higher number, does
// not make the computer exchange without end.
func TestMDMExchangeBounded(t *testing.T) {
	x := exchanging(t)
	revision := uint64(1)
	x.mdm.answer = func(e *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
		revision++
		a.Number = e.Number + 5
		a.Documents = [][]byte{x.document(policy.MDMComputer, revision, policy.Computer{})}
	}
	x.sync(nil)
	if n := len(x.mdm.got); n < 2 || n > 3 {
		t.Fatalf("%d exchanges", n)
	}
	// A number that would leave none to go on with.
	x.mdm.answer = func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) { a.Number = 1<<64 - 1 }
	x.sync(nil)
	if x.client.kept.Number > 1000 {
		t.Fatalf("number %d", x.client.kept.Number)
	}
}

// The number is on the disk before the message leaves; a file of before
// restored, or lost, goes on above the number the MDM gives, at once.
func TestMDMExchangeNumber(t *testing.T) {
	x := exchanging(t)
	x.mdm.lost = errMDMUnreachable
	x.sync(errMDMUnreachable)
	before, err := os.ReadFile(x.client.path)
	if err != nil {
		t.Fatal(err)
	}
	x.restart()
	x.mdm.lost = nil
	x.sync(nil)
	x.sync(nil)
	if !slices.Equal(x.mdm.numbers(), []uint64{1, 2, 3}) {
		t.Fatalf("%v", x.mdm.numbers())
	}
	for _, restore := range []func() error{
		func() error { return os.WriteFile(x.client.path, before, 0o600) },
		func() error { return os.Remove(x.client.path) },
		func() error { return os.WriteFile(x.client.path, []byte(`{"version":1,"number":-1}`), 0o600) },
	} {
		if err := restore(); err != nil {
			t.Fatal(err)
		}
		known := x.mdm.number
		x.erased = []envlist.Erased{{Person: "lucie", Instance: "web", ErasedUnix: 1}}
		x.restart()
		x.mdm.got = nil
		x.sync(nil)
		if n := x.mdm.numbers(); len(n) != 2 || n[0] > known || n[1] != known+1 {
			t.Fatalf("%v after %d", n, known)
		}
		// Told by the state of the second alone, the first left out.
		if len(x.erased) != 0 {
			t.Fatal("erased islets not told")
		}
	}
	// Not written, nothing leaves.
	x.mdm.got = nil
	x.client.path = filepath.Join(x.client.path, "not-a-directory")
	if err := x.client.sync(t.Context()); err == nil || len(x.mdm.got) != 0 {
		t.Fatalf("sent without its number kept: %v", err)
	}
}

// The challenge of an MDM that does not have the enrollment confirmed is
// given back at once with the enrollment; again, it is a failure.
func TestMDMExchangeChallenge(t *testing.T) {
	x := exchanging(t)
	challenge := bytes.Repeat([]byte{7}, mdmexchange.ChallengeSize)
	asked := func(a *mdmexchangev1.Answer) {
		a.Reset()
		a.Outcome, a.Challenge = mdmexchangev1.Outcome_OUTCOME_CHALLENGE, challenge
	}
	x.mdm.answer = func(e *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
		if e.Enrollment == nil {
			asked(a)
		}
	}
	x.sync(nil)
	id, err := x.o.Identity()
	if err != nil {
		t.Fatal(err)
	}
	if e := x.mdm.got[1].Enrollment; len(x.mdm.got) != 2 || !bytes.Equal(e.Challenge, challenge) || !bytes.Equal(e.Request, id.Request[:]) || e.InventoryId != "ATOLL-1" {
		t.Fatalf("%v", x.mdm.got)
	}
	last := x.client.kept.LastUnix
	x.mdm.got, x.mdm.answer = nil, func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) { asked(a) }
	x.sync(errMDMChallenged)
	if len(x.mdm.got) != 2 || x.client.kept.LastUnix != last {
		t.Fatalf("%d exchanges", len(x.mdm.got))
	}
}

// Nothing an answer other than DONE carries is applied nor confirmed.
func TestMDMExchangeRefused(t *testing.T) {
	x := exchanging(t)
	for outcome, want := range map[mdmexchangev1.Outcome]struct {
		err     error
		problem mdmSyncProblem
	}{
		mdmexchangev1.Outcome_OUTCOME_ENROLLMENT_UNKNOWN: {errMDMUnknown, mdmSyncEnrollment},
		mdmexchangev1.Outcome_OUTCOME_REMOVED:            {errMDMRemoved, mdmSyncRemoved},
		mdmexchangev1.Outcome_OUTCOME_VERSION_UNKNOWN:    {errMDMVersion, mdmSyncVersion},
	} {
		x.mdm.answer = func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
			a.Outcome, a.SearchUpdates = outcome, true
			a.Documents = [][]byte{x.document(policy.MDMComputer, 2, policy.Computer{})}
		}
		x.sync(want.err)
		if x.policies.MDMRevision(policy.MDMComputer, "") != 1 || x.searches != 0 || mdmProblemOf(want.err) != want.problem || x.client.kept.LastUnix != 0 {
			t.Errorf("%v: something taken", outcome)
		}
	}
	x.mdm.answer, x.mdm.garbled = nil, true
	x.sync(mdmexchange.ErrInvalid)
	for err, want := range map[error]mdmSyncProblem{
		mdmexchange.ErrInvalid: mdmSyncServer, errMDMServer: mdmSyncServer, errMDMRefused: mdmSyncServer, errMDMClock: mdmSyncClock,
		errMDMUnreachable: mdmSyncUnreachable, errMDMBusy: mdmSyncUnreachable, enrollment.ErrKeyLost: mdmSyncEnrollment, os.ErrPermission: mdmSyncUnreachable,
	} {
		if got := mdmProblemOf(err); got != want {
			t.Errorf("%v: %v", err, got)
		}
	}
}

// Every stop between two steps, the answer lost or the agent killed: what
// was not applied is given again, and it ends the same.
func TestMDMExchangeCut(t *testing.T) {
	type cut struct{}
	for _, step := range []string{"answer", "applied", "search"} {
		t.Run(step, func(t *testing.T) {
			x := exchanging(t)
			next := newFakeMDM(t)
			x.web.mdms[otherMDM] = next
			file := x.file(otherMDM, next, x.enrollingComputer.mdm.Signer)
			documents := [][]byte{x.document(policy.MDMComputer, 2, policy.Computer{})}
			addition := x.addition(anne(t), 1)
			for _, m := range []*fakeMDM{x.mdm, next} {
				m.gives(file, 2, documents...)
				given := m.answer
				m.answer = func(e *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
					given(e, a)
					if !slices.ContainsFunc(m.state.People, func(p *mdmreportv1.Person) bool { return p.Id == "anne" }) {
						a.Additions = [][]byte{addition}
					}
					a.SearchUpdates = true
				}
			}
			switch step {
			case "answer":
				x.mdm.lost = errMDMUnreachable
				x.sync(errMDMUnreachable)
				x.mdm.lost = nil
			case "applied":
				x.applied = func() { panic(cut{}) }
			case "search":
				x.client.searchUpdates = func() { panic(cut{}) }
			}
			if step != "answer" {
				func() {
					defer func() {
						if r := recover(); r != (cut{}) {
							t.Fatalf("not cut: %v", r)
						}
					}()
					x.client.sync(t.Context())
				}()
			}
			x.applied = func() {}
			x.restart()
			x.sync(nil)
			if !bytes.Equal(x.policies.MDMFile(), file) || x.policies.MDMRevision(policy.MDMComputer, "") != 2 || !x.people.Known("anne") || x.searches == 0 || len(x.refusals()) != 0 {
				t.Fatalf("not whole: %v", x.refusals())
			}
			x.sync(nil)
			if x.client.kept.MDM.Origin != otherMDM {
				t.Fatal("not at the new MDM")
			}
			seen := append(x.mdm.numbers(), next.numbers()...)
			if !slices.IsSorted(seen) || len(slices.Compact(slices.Clone(seen))) != len(seen) {
				t.Fatalf("numbers: %v", seen)
			}
		})
	}
}

// A file that names an MDM that does not answer, or does not know the
// computer: the former is kept, across a restart, and corrects it.
func TestMDMExchangeAddress(t *testing.T) {
	for name, wrong := range map[string]func(*exchangeTest) *fakeMDM{
		"nobody": func(*exchangeTest) *fakeMDM { return nil },
		"server": func(*exchangeTest) *fakeMDM { return &fakeMDM{fail: errMDMServer} },
		"key":    func(x *exchangeTest) *fakeMDM { return newFakeMDM(x.t) },
		"garbled": func(x *exchangeTest) *fakeMDM {
			return &fakeMDM{key: x.exchange, garbled: true}
		},
		"unknown": func(x *exchangeTest) *fakeMDM {
			return &fakeMDM{key: x.exchange, answer: func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
				a.Outcome = mdmexchangev1.Outcome_OUTCOME_ENROLLMENT_UNKNOWN
			}}
		},
		"busy": func(*exchangeTest) *fakeMDM { return &fakeMDM{fail: mdmBusyError{After: time.Minute}} },
		"challenging": func(x *exchangeTest) *fakeMDM {
			return &fakeMDM{key: x.exchange, answer: func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
				a.Outcome, a.Challenge = mdmexchangev1.Outcome_OUTCOME_CHALLENGE, make([]byte, 32)
			}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := exchanging(t)
			x.web.mdms[otherMDM] = wrong(x)
			if x.web.mdms[otherMDM] == nil {
				delete(x.web.mdms, otherMDM)
			}
			named := &fakeMDM{key: x.exchange}
			x.mdm.gives(x.file(otherMDM, named, x.enrollingComputer.mdm.Signer), 0)
			x.sync(nil)
			if x.client.kept.MDM.Origin != firstMDM || x.policies.MDMFile() == nil {
				t.Fatal("former MDM forgotten")
			}
			x.restart()
			// The former still accepts: the exchange is one.
			x.sync(nil)
			// Neither answers: the reason is that of the new one.
			x.mdm.fail = errMDMUnreachable
			if err := x.client.sync(t.Context()); err == nil || name == "unknown" && !errors.Is(err, errMDMUnknown) {
				t.Fatal(err)
			}
			x.mdm.fail = nil
			corrected := newFakeMDM(t)
			const third = "https://mdm3.example.org"
			x.web.mdms[third] = corrected
			x.mdm.gives(x.file(third, corrected, x.enrollingComputer.mdm.Signer), 0)
			x.sync(nil)
			if x.client.kept.MDM.Origin != third || len(corrected.got) == 0 {
				t.Fatalf("still at %s", x.client.kept.MDM.Origin)
			}
			// The new one accepted: the former is never called again.
			before := len(x.mdm.got)
			corrected.fail = errMDMUnreachable
			x.sync(errMDMUnreachable)
			if len(x.mdm.got) != before {
				t.Fatal("former MDM called again")
			}
		})
	}
}

// While the new MDM has not taken over, what the person reads is its trouble,
// never that the former no longer manages the computer.
func TestMDMExchangeFormerRemoved(t *testing.T) {
	x := exchanging(t)
	x.mdm.gives(x.file(otherMDM, &fakeMDM{key: x.exchange}, x.enrollingComputer.mdm.Signer), 0)
	x.sync(nil)
	removes := func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
		a.Outcome = mdmexchangev1.Outcome_OUTCOME_REMOVED
	}
	x.mdm.answer = removes
	for problem, fail := range map[mdmSyncProblem]error{
		mdmSyncUnreachable: errMDMUnreachable, mdmSyncServer: errMDMServer, mdmSyncClock: errMDMClock,
	} {
		x.web.mdms[otherMDM] = &fakeMDM{fail: fail}
		before := len(x.mdm.got)
		if err := x.client.sync(t.Context()); mdmProblemOf(err) != problem || len(x.mdm.got) == before {
			t.Fatalf("%v: shown %v", fail, err)
		}
	}
	x.web.mdms[otherMDM] = &fakeMDM{key: x.exchange, answer: removes}
	if err := x.client.sync(t.Context()); mdmProblemOf(err) != mdmSyncRemoved {
		t.Fatalf("removed from the new one: %v", err)
	}
}

// A failure of the computer itself does not call the former MDM, nor does one
// once the new one has accepted.
func TestMDMExchangeFailsHere(t *testing.T) {
	x := exchanging(t)
	next := newFakeMDM(t)
	x.mdm.gives(x.file(otherMDM, next, x.enrollingComputer.mdm.Signer), 0)
	x.sync(nil)
	x.web.mdms[otherMDM] = next
	before := len(x.mdm.got)
	path := x.client.path
	// Nothing can be noted: before the message, then once accepted.
	x.client.path = filepath.Join(path, "none")
	var here mdmHereError
	if err := x.client.sync(t.Context()); !errors.As(err, &here) || len(next.got) != 0 {
		t.Fatal(err)
	}
	x.client.path = path
	next.answer = func(*mdmexchangev1.Exchange, *mdmexchangev1.Answer) {
		x.client.path = filepath.Join(path, "none")
	}
	if err := x.client.sync(t.Context()); !errors.As(err, &here) || len(next.got) != 1 {
		t.Fatal(err)
	}
	if len(x.mdm.got) != before {
		t.Fatal("former MDM called")
	}
}

// What the computer refuses is told with its reason, across a restart,
// until another is accepted; one refusal takes nothing of the rest.
func TestMDMExchangeRefusals(t *testing.T) {
	x := exchanging(t)
	give := func(f func(a *mdmexchangev1.Answer)) {
		x.t.Helper()
		x.mdm.answer = func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) { f(a) }
		x.sync(nil)
	}
	told := func(name string, want ...*mdmreportv1.Refusal) {
		t.Helper()
		x.restart()
		x.mdm.answer = nil
		x.sync(nil)
		if !proto.Equal(&mdmreportv1.DeviceState{Refusals: x.mdm.state.Refusals}, &mdmreportv1.DeviceState{Refusals: want}) {
			t.Fatalf("%s: %v", name, x.mdm.state.Refusals)
		}
	}
	settings := func(reason mdmreportv1.RefusalReason, revision uint64) *mdmreportv1.Refusal {
		return &mdmreportv1.Refusal{Part: mdmreportv1.RefusedPart_REFUSED_PART_SETTINGS, Reason: reason, Revision: revision}
	}
	person := func(reason mdmreportv1.RefusalReason, id string, revision uint64) *mdmreportv1.Refusal {
		return &mdmreportv1.Refusal{Part: mdmreportv1.RefusedPart_REFUSED_PART_PERSON, Reason: reason, Person: id, Revision: revision}
	}
	give(func(a *mdmexchangev1.Answer) {
		a.Documents = [][]byte{x.document(policy.MDMOrganization, 3, policy.Organization{Name: "Orga", Background: "sha256:" + strings.Repeat("a", 64)})}
	})
	told("settings", settings(mdmreportv1.RefusalReason_REFUSAL_REASON_FILE_MISSING, 3))

	give(func(a *mdmexchangev1.Answer) {
		a.Documents = [][]byte{x.document(policy.MDMComputer, 1, policy.Computer{UpdateCheckHours: &policy.Setting[int]{Value: 24}})}
	})
	told("older", settings(mdmreportv1.RefusalReason_REFUSAL_REASON_OLDER, 1))

	// A file of another organization: its part alone is refused.
	stranger := exchanging(t)
	give(func(a *mdmexchangev1.Answer) {
		a.OrganizationFile = stranger.file(firstMDM, stranger.mdm, stranger.enrollingComputer.mdm.Signer)
		a.Documents = [][]byte{x.document(policy.MDMComputer, 2, policy.Computer{})}
	})
	if x.policies.MDMRevision(policy.MDMComputer, "") != 1 {
		t.Fatal("documents applied without their file")
	}
	file := &mdmreportv1.Refusal{Part: mdmreportv1.RefusedPart_REFUSED_PART_ORGANIZATION_FILE, Reason: mdmreportv1.RefusalReason_REFUSAL_REASON_OTHER_ORGANIZATION}
	told("file", settings(mdmreportv1.RefusalReason_REFUSAL_REASON_OLDER, 1), file)

	// Settings accepted; Lucie is known; what does not read names nobody.
	give(func(a *mdmexchangev1.Answer) {
		a.Documents = [][]byte{x.document(policy.MDMComputer, 2, policy.Computer{})}
		a.Additions = [][]byte{[]byte("noise"), x.addition(enrolledPerson(t, "lucie", "Lucie", luciesCode, nil, nil), 4)}
	})
	known := person(mdmreportv1.RefusalReason_REFUSAL_REASON_PERSON_KNOWN, "lucie", 4)
	unread := person(mdmreportv1.RefusalReason_REFUSAL_REASON_INVALID, "", 0)
	told("person", file, unread, known)
	give(func(a *mdmexchangev1.Answer) {
		a.OrganizationFile = x.file(firstMDM, x.mdm, x.enrollingComputer.mdm.Signer)
		if !slices.ContainsFunc(x.mdm.state.People, func(p *mdmreportv1.Person) bool { return p.Id == "anne" }) {
			a.Additions = [][]byte{x.addition(anne(t), 1)}
		}
	})
	told("file accepted", known)
	if !x.people.Known("anne") {
		t.Fatal("Anne not added")
	}
}

// Lists refused: nothing that came with them is applied. Lists alone
// apply, whatever else holds, and what they revoke is refused after.
func TestMDMExchangeRevocations(t *testing.T) {
	x := exchanging(t)
	org := x.enrollingComputer.mdm
	x.mdm.answer = func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
		a.RevocationLists = [][]byte{[]byte("noise")}
		a.Documents = [][]byte{x.document(policy.MDMComputer, 2, policy.Computer{})}
		a.Additions = [][]byte{x.addition(anne(t), 1)}
	}
	x.sync(nil)
	if r := x.refusals(); len(r) != 1 || r[0].Part != mdmreportv1.RefusedPart_REFUSED_PART_REVOCATION_LISTS || r[0].Reason != mdmreportv1.RefusalReason_REFUSAL_REASON_INVALID ||
		x.people.Known("anne") || x.policies.MDMRevision(policy.MDMComputer, "") != 1 {
		t.Fatalf("%v", r)
	}
	document, addition := x.document(policy.MDMComputer, 2, policy.Computer{}), x.addition(anne(t), 1)
	list, err := org.Authority.Revoke(big.NewInt(1), []*big.Int{leafOf(t, org.Signer).SerialNumber}, x.now)
	if err != nil {
		t.Fatal(err)
	}
	x.mdm.got = nil
	x.mdm.answer = func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
		a.RevocationLists, a.Documents, a.Additions = [][]byte{list}, [][]byte{document}, [][]byte{addition}
	}
	x.sync(nil)
	digest := sha256.Sum256(list)
	x.mdm.answer = nil
	x.sync(nil)
	if got := x.mdm.got[len(x.mdm.got)-1].RevocationLists; len(got) != 1 || !bytes.Equal(got[0], digest[:]) {
		t.Fatalf("list not kept: %v", got)
	}
	if r := x.refusals(); len(r) != 2 || r[0].Reason != mdmreportv1.RefusalReason_REFUSAL_REASON_REVOKED || r[1].Reason != mdmreportv1.RefusalReason_REFUSAL_REASON_REVOKED || x.people.Known("anne") {
		t.Fatalf("%v", r)
	}
}

// The refusals of people are bounded to what the MDM reads.
func TestMDMExchangeRefusalsBounded(t *testing.T) {
	x := exchanging(t)
	for i := range maxRefusedPeople + 3 {
		who := mdmRefusal{Part: mdmreportv1.RefusedPart_REFUSED_PART_PERSON, Person: "p" + big.NewInt(int64(i)).String()}
		x.client.attempt([]mdmRefusal{who}, func() (bool, error) { return false, errAdditionRemoved })
	}
	// Nameless, for a cause that would make the MDM refuse the whole state.
	x.client.attempt([]mdmRefusal{{Part: mdmreportv1.RefusedPart_REFUSED_PART_PERSON}}, func() (bool, error) { return false, os.ErrPermission })
	if r := x.refusals(); len(r) != maxRefusedPeople || r[0].Person != "p3" {
		t.Fatalf("%d, %v", len(r), r[0])
	}
	x.restart()
	if len(x.refusals()) != maxRefusedPeople {
		t.Fatal("not read back")
	}
}

// The administrator code and the journal go with the exchange and are
// confirmed by it alone; a long journal takes several in a row.
func TestMDMExchangeCodeAndJournal(t *testing.T) {
	x := exchanging(t)
	j, on, managed, _ := fakeJournal(t)
	journalctl := mdmjournal.Journalctl
	mdmjournal.Journalctl = "/nonexistent"
	t.Cleanup(func() { mdmjournal.Journalctl = journalctl })
	*on, *managed = true, true
	j.apply(t.Context())
	t.Cleanup(j.stop)
	for i := range 2*mdmjournal.MaxBatch + 1 {
		j.queue.Read(&mdmjournal.Record{Kind: "admin-mode-opened"}, "s=a;i="+big.NewInt(int64(i)).String())
	}
	x.client.journal = j
	uses := 0
	x.client.code.afterUse = func() { uses++ }
	if err := x.client.code.setCode("", "first code"); err != nil {
		t.Fatal(err)
	}
	if err := x.client.code.endWait("first code"); err != nil || uses == 0 {
		t.Fatal(uses, err)
	}
	entries := 0
	x.mdm.lost = errMDMUnreachable
	x.sync(errMDMUnreachable)
	x.mdm.lost = nil
	x.mdm.answer = func(e *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
		if e.AdministratorCode != nil {
			a.AdministratorCode = &mdmreportv1.AdministratorCodeReceived{Id: e.AdministratorCode.Id}
		}
		if e.JournalKey != nil {
			a.JournalKey = &mdmreportv1.JournalKeyReceived{Id: e.JournalKey.Id}
		}
		if e.Journal != nil {
			batch := new(mdmreportv1.JournalBatch)
			if err := proto.Unmarshal(e.Journal, batch); err != nil {
				t.Error(err)
			}
			entries += len(batch.Entries)
			a.Journal = &mdmreportv1.JournalReceived{Queue: batch.Queue, Through: batch.Through}
		}
	}
	x.mdm.got = nil
	x.sync(nil)
	first := x.mdm.got[0]
	if len(x.mdm.got) != 3 || entries != 2*mdmjournal.MaxBatch+1 || first.AdministratorCode == nil || first.JournalKey == nil {
		t.Fatalf("%d exchanges, %d entries", len(x.mdm.got), entries)
	}
	if x.client.code.codeToSend() != nil || j.journalKeyToSend() != nil || x.mdm.got[1].AdministratorCode != nil {
		t.Fatal("not confirmed")
	}
}

// The exchanges follow the space: none closed, one at its opening, then at
// the interval, spaced when asked, backed off after failures.
func TestMDMExchangeMoments(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := exchanging(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer synctest.Wait()
		defer cancel()
		c := x.client
		told := make(chan struct{}, 1000)
		c.Changed(func() { told <- struct{}{} })
		go c.run(ctx)
		count := func(name string, want int) {
			t.Helper()
			synctest.Wait()
			x.web.mu.Lock()
			defer x.web.mu.Unlock()
			if got := len(x.mdm.got); got != want {
				t.Fatalf("%s: %d exchanges, not %d", name, got, want)
			}
		}
		fail := func(err error) {
			x.web.mu.Lock()
			defer x.web.mu.Unlock()
			x.mdm.fail = err
		}
		c.Sync()
		c.internetRestored()
		c.codeUsed()
		time.Sleep(48 * time.Hour)
		count("closed", 0)
		if s := c.Status(); !s.Managed || s.Running || !s.Last.IsZero() {
			t.Fatalf("%+v", s)
		}
		c.spaceMoved(true)
		count("opened", 1)
		if s := c.Status(); s.Last.IsZero() || s.Problem != mdmSyncNone || len(told) < 2 {
			t.Fatalf("%+v", s)
		}
		// Asked many times at once: one more, once spaced.
		for range 20 {
			c.Sync()
		}
		count("asked", 1)
		if !c.Status().Running {
			t.Fatal("asked, not shown")
		}
		time.Sleep(mdmSpacing)
		count("spaced", 2)
		c.networkChanged()
		time.Sleep(mdmInterval - time.Minute)
		count("before the interval", 2)
		time.Sleep(mdmInterval/10 + time.Minute)
		count("interval", 3)
		time.Sleep(mdmSpacing)
		c.codeUsed()
		count("code used", 4)
		fail(errMDMUnreachable)
		time.Sleep(mdmInterval + mdmInterval/10)
		synctest.Wait()
		if c.Status().Problem != mdmSyncUnreachable {
			t.Fatalf("%+v", c.Status())
		}
		fail(nil)
		time.Sleep(mdmSpacing)
		c.networkChanged()
		count("network changed after a failure", 5)
		// Busy: left alone as long as it asks, within a bound.
		fail(mdmBusyError{After: 1000 * time.Hour})
		time.Sleep(mdmSpacing)
		c.Sync()
		synctest.Wait()
		fail(nil)
		c.Sync()
		time.Sleep(mdmMaxBusy - time.Second)
		count("busy", 5)
		time.Sleep(time.Second)
		count("busy no more", 6)
		c.Sync()
		c.spaceMoved(false)
		time.Sleep(48 * time.Hour)
		count("closed again", 6)
	})
}

// The space closed while a message is under way cuts it, and nothing more
// leaves; asked from everywhere at once, one exchange at a time.
func TestMDMExchangeClosedUnderWay(t *testing.T) {
	x := exchanging(t)
	waiting := &waitingMDM{in: make(chan struct{}), fakeWeb: x.web}
	x.client.transport = waiting
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		x.client.run(ctx)
		close(done)
	}()
	x.client.spaceMoved(true)
	<-waiting.in
	for range 8 {
		go x.client.Sync()
		go x.client.networkChanged()
		go x.client.Status()
	}
	if !x.client.Status().Running {
		t.Error("not shown under way")
	}
	x.client.spaceMoved(false)
	for x.client.Status().Running {
		time.Sleep(time.Millisecond)
	}
	if s := x.client.Status(); s.Problem != mdmSyncNone || !s.Last.IsZero() {
		t.Errorf("%+v", s)
	}
	cancel()
	<-done
	if len(x.mdm.got) != 0 || waiting.calls != 1 {
		t.Errorf("%d calls", waiting.calls)
	}
}

// waitingMDM never answers before its context ends.
type waitingMDM struct {
	*fakeWeb
	in    chan struct{}
	calls int
}

func (w *waitingMDM) Exchange(ctx context.Context, _ string, _ []byte, _ func(*ecdsa.PublicKey) ([]byte, error), _ []byte) ([]byte, error) {
	w.calls++
	w.in <- struct{}{}
	<-ctx.Done()
	return nil, ctx.Err()
}

// What the exchanges keep reads strictly.
func TestMDMExchangeFile(t *testing.T) {
	for _, raw := range []string{``, `{}`, `{"version":2,"number":1}`, `{"version":1,"number":1,"more":1}`, `{"version":1,"number":9223372036854775807}`,
		`{"version":1,"number":1,"mdm":{"origin":"https://mdm.example.org","exchangeKey":"AA==","authority":"AA=="}}`,
		`{"version":1,"number":1,"refusals":[{"part":4,"reason":3}]}`, `{"version":1,"number":1,"refusals":[{"part":1,"reason":1,"person":"lucie"}]}`, `{"version":1,"number":1,"refusals":[{"part":1,"reason":99}]}`,
		`{"version":1,"number":1,"refusals":[{"part":1,"reason":1},{"part":1,"reason":2}]}`} {
		if _, err := readMDMExchange([]byte(raw)); err == nil {
			t.Errorf("read: %s", raw)
		}
	}
	if f, err := readMDMExchange([]byte(`{"version":1,"number":3}`)); err != nil || f.Number != 3 {
		t.Error(f, err)
	}
}

// The reasons said to the MDM, by the errors of the parts refused.
func TestMDMRefusalReason(t *testing.T) {
	for err, want := range map[error]mdmreportv1.RefusalReason{
		orgca.ErrExpired:           mdmreportv1.RefusalReason_REFUSAL_REASON_EXPIRED,
		policystore.ErrMissing:     mdmreportv1.RefusalReason_REFUSAL_REASON_FILE_MISSING,
		policystore.ErrMDMConflict: mdmreportv1.RefusalReason_REFUSAL_REASON_CONFLICT,
		errPersonsFull:             mdmreportv1.RefusalReason_REFUSAL_REASON_FULL,
		errAdditionRemoved:         mdmreportv1.RefusalReason_REFUSAL_REASON_PERSON_REMOVED,
		errAdditionSession:         mdmreportv1.RefusalReason_REFUSAL_REASON_FAILED,
		os.ErrPermission:           mdmreportv1.RefusalReason_REFUSAL_REASON_FAILED,
	} {
		if got := refusalReason(err); got != want {
			t.Errorf("%v: %v", err, got)
		}
	}
}

// Cut between two confirmations: what was not confirmed is given again, and
// confirmed by the next exchange; what was is not.
func TestMDMExchangeConfirmationsCut(t *testing.T) {
	x := exchanging(t)
	j, on, managed, _ := fakeJournal(t)
	journalctl := mdmjournal.Journalctl
	mdmjournal.Journalctl = "/nonexistent"
	t.Cleanup(func() { mdmjournal.Journalctl = journalctl })
	*on, *managed = true, true
	j.apply(t.Context())
	t.Cleanup(j.stop)
	j.queue.Read(&mdmjournal.Record{Kind: "admin-mode-opened"}, "s=a;i=1")
	x.client.journal = j
	if err := x.client.code.setCode("", "first code"); err != nil {
		t.Fatal(err)
	}
	if err := x.client.code.endWait("first code"); err != nil {
		t.Fatal(err)
	}
	x.erased = []envlist.Erased{{Person: "lucie", Instance: "web", ErasedUnix: 1}}
	x.mdm.answer = func(e *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
		if e.AdministratorCode != nil {
			a.AdministratorCode = &mdmreportv1.AdministratorCodeReceived{Id: e.AdministratorCode.Id}
		}
		if e.JournalKey != nil {
			a.JournalKey = &mdmreportv1.JournalKeyReceived{Id: e.JournalKey.Id}
		}
		if e.Journal != nil {
			batch := new(mdmreportv1.JournalBatch)
			if err := proto.Unmarshal(e.Journal, batch); err != nil {
				t.Error(err)
			}
			a.Journal = &mdmreportv1.JournalReceived{Queue: batch.Queue, Through: batch.Through}
		}
	}
	// Each exchange is cut one confirmation further.
	type cut struct{}
	whole := x.client.erasedGiven
	for i, stop := range []func(){
		func() { x.client.erasedGiven = func(e []envlist.Erased) error { _ = whole(e); panic(cut{}) } },
		func() { x.client.journal = nil; x.client.searchUpdates = func() { panic(cut{}) } },
	} {
		answer := x.mdm.answer
		x.mdm.answer = func(e *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) { answer(e, a); a.SearchUpdates = true }
		stop()
		func() {
			defer func() {
				if r := recover(); r != (cut{}) {
					t.Fatalf("%d: not cut: %v", i, r)
				}
			}()
			x.client.sync(t.Context())
		}()
		x.mdm.answer = answer
		x.restart()
		x.client.journal = j
		if len(x.erased) != 0 || (x.client.code.codeToSend() == nil) != (i == 1) || j.journalKeyToSend() == nil {
			t.Fatalf("cut %d: %v, code %v", i, x.erased, x.client.code.codeToSend())
		}
	}
	x.sync(nil)
	if batch, err := j.journalToSend(); err != nil || batch != nil || j.journalKeyToSend() != nil || x.client.code.codeToSend() != nil {
		t.Fatalf("not all confirmed: %v %v", batch, err)
	}
}

// Cut between two people to add: the first is there once, the second comes
// with the next exchange, and none is said refused.
func TestMDMExchangeAdditionsCut(t *testing.T) {
	x := exchanging(t)
	people := []string{"anne", "marc"}
	additions := [][]byte{x.addition(anne(t), 1), x.addition(enrolledPerson(t, "marc", "Marc", luciesCode, nil, nil), 1)}
	x.mdm.answer = func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
		for i, id := range people {
			if !slices.ContainsFunc(x.mdm.state.People, func(p *mdmreportv1.Person) bool { return p.Id == id }) {
				a.Additions = append(a.Additions, additions[i])
			}
		}
	}
	type cut struct{}
	x.client.additions.changed = func() { panic(cut{}) }
	func() {
		defer func() {
			if r := recover(); r != (cut{}) {
				t.Fatalf("not cut: %v", r)
			}
		}()
		x.client.sync(t.Context())
	}()
	x.restart()
	if !x.people.Known("anne") || x.people.Known("marc") {
		t.Fatal("not cut between the two")
	}
	x.sync(nil)
	if !x.people.Known("anne") || !x.people.Known("marc") || len(x.refusals()) != 0 || len(x.people.List()) != 3 {
		t.Fatalf("%v, %v", x.people.List(), x.refusals())
	}
}

// Settings the MDM gave and the computer refused, then a folder of the MDM
// accepted on a key: the refusal is told no more, after a restart either.
func TestMDMExchangeFolderAccepted(t *testing.T) {
	x := exchanging(t)
	org, background := x.enrollingComputer.mdm, []byte("image")
	refuse := func(revision uint64) {
		t.Helper()
		x.mdm.answer = func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
			a.Documents = [][]byte{x.document(policy.MDMOrganization, revision, policy.Organization{Name: "Orga", Background: "sha256:" + strings.Repeat("a", 64)})}
			a.Additions = [][]byte{x.addition(enrolledPerson(t, "lucie", "Lucie", luciesCode, nil, nil), 4)}
		}
		x.sync(nil)
		x.mdm.answer = nil
		if r := x.refusals(); len(r) != 2 || r[0].Part != mdmreportv1.RefusedPart_REFUSED_PART_SETTINGS {
			t.Fatalf("%v", r)
		}
	}
	key := x.folder(org, "poste-01", x.deviceKey(), x.settings(org, "poste-01", 2, true, background), background)
	take := func() {
		t.Helper()
		tr := x.transfer(key)
		tr.folderAccepted = x.client.folderAccepted
		if _, answer := importFolder(t, tr); answer.Error != "" {
			t.Fatal(answer.Error)
		}
	}
	refuse(3)
	take()
	x.restart()
	x.sync(nil)
	if r := x.mdm.state.Refusals; len(r) != 1 || r[0].Part != mdmreportv1.RefusedPart_REFUSED_PART_PERSON || x.mdm.state.ComputerRevision != 2 {
		t.Fatalf("still told: %v", r)
	}
	// Given again, it changes nothing: more recent settings stay refused.
	refuse(3)
	take()
	if r := x.refusals(); len(r) != 2 {
		t.Fatalf("forgotten: %v", r)
	}
	// Accepted while the exchange does something else: its refusal does not
	// come back.
	x.client.attempt([]mdmRefusal{{Part: mdmreportv1.RefusedPart_REFUSED_PART_PERSON, Person: "marc"}}, func() (bool, error) {
		x.client.folderAccepted(nil, nil, true)
		return false, errPersonsFull
	})
	if r := x.refusals(); len(r) != 2 || r[0].Person != "lucie" || r[1].Person != "marc" {
		t.Fatalf("%v", r)
	}
}

// The request for assistance goes with each exchange until the MDM says it
// has that one, whatever is lost meanwhile.
func TestMDMExchangeAssistance(t *testing.T) {
	x := exchanging(t)
	files := memFiles{}
	name, asking := "Portable de Lucie", (*assistance)(nil)
	open := func() {
		asking, _ = newTestAssistance()
		asking.name = func() string { return name }
		asking.reload(files)
		x.client.asking = asking
	}
	open()
	x.sync(nil)
	if x.mdm.got[0].Assistance != nil {
		t.Fatal("given though nothing was asked")
	}
	if err := asking.ask("L’écran reste noir"); err != nil {
		t.Fatal(err)
	}
	id := asking.assistanceToSend().Id
	received := func(id []byte) func(*mdmexchangev1.Exchange, *mdmexchangev1.Answer) {
		return func(e *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
			if e.Assistance != nil {
				a.Assistance = &mdmexchangev1.AssistanceReceived{Id: id}
			}
		}
	}
	waiting := func(when string) {
		t.Helper()
		if s := asking.state(); !s.GetWaiting() || !bytes.Equal(asking.assistanceToSend().GetId(), id) {
			t.Fatalf("%s: %v", when, s)
		}
	}
	// The answer lost, then another request confirmed, or none.
	x.mdm.answer, x.mdm.lost = received(id), errMDMUnreachable
	x.sync(errMDMUnreachable)
	x.mdm.lost = nil
	waiting("lost")
	for _, other := range [][]byte{nil, bytes.Repeat([]byte{1}, mdmexchange.AssistanceID)} {
		x.mdm.answer = received(other)
		x.sync(nil)
		waiting("another")
	}
	// Refused, whatever the answer carries.
	x.mdm.answer = func(e *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
		received(id)(e, a)
		a.Outcome = mdmexchangev1.Outcome_OUTCOME_REMOVED
	}
	x.sync(errMDMRemoved)
	waiting("removed")
	// The space closed between the message and its answer, then suspended:
	// the exchange succeeds all the same.
	for _, files := range []personaldir.Files{personaldir.Closed{}, refusingFiles{files}} {
		x.mdm.answer = func(e *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
			received(id)(e, a)
			asking.reload(files)
		}
		x.sync(nil)
		x.restart()
		open()
		waiting("closed")
	}
	// A name the MDM would refuse the message for is left out.
	name = " invalide\x00"
	x.mdm.answer = nil
	x.sync(nil)
	if a := x.mdm.got[len(x.mdm.got)-1].Assistance; a.GetComputerName() != "" || a.GetText() != "L’écran reste noir" || !bytes.Equal(a.GetId(), id) {
		t.Fatalf("%v", a)
	}
	// The file names another MDM, which does not answer: the former has the
	// request, once.
	x.mdm.answer = nil
	x.mdm.gives(x.file(otherMDM, newFakeMDM(t), x.enrollingComputer.mdm.Signer), 0)
	x.sync(nil)
	waiting("changing")
	x.mdm.answer = received(id)
	x.sync(nil)
	if s := asking.state(); s.Waiting || s.ReceivedUnix == 0 || x.client.keeps().MDM.Origin != firstMDM {
		t.Fatalf("not received by the former MDM: %v", s)
	}
	x.sync(nil)
	if x.mdm.got[len(x.mdm.got)-1].Assistance != nil {
		t.Fatal("given again")
	}
}

// A source of the updates the MDM removes stops the download that reads
// from it, even stalled, as soon as the exchange brings the document; a
// document that leaves the source as it is stops nothing.
func TestMDMExchangeSourceRemoved(t *testing.T) {
	x := exchanging(t)
	var ops systemOperations
	source := func() policy.UpdateSource { return x.policies.ShownComputer().SystemSource() }
	x.applied = func() { ops.sourceChanged(source()) }
	mirror := testMirror(t, "https://miroir.example.org/atoll")
	give := func(revision uint64, c policy.Computer, locks map[string]policy.Lock) {
		t.Helper()
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: policy.MDMComputer, Revision: revision, Locks: locks, Document: data}, x.enrollingComputer.mdm.Signer)
		if err != nil {
			t.Fatal(err)
		}
		x.mdm.gives(nil, revision, raw)
		x.sync(nil)
		if x.mdm.state.ComputerRevision != revision {
			t.Fatalf("revision %d, want %d", x.mdm.state.ComputerRevision, revision)
		}
	}
	locks := map[string]policy.Lock{"updateSource": policy.LockAll}
	given := policy.Computer{UpdateSource: &policy.Setting[policy.UpdateSource]{Value: mirror}}
	give(2, given, locks)
	from := source()
	if from != mirror {
		t.Fatal("source not in force", from.URL)
	}

	ctx, end, _ := ops.begin(t.Context(), time.Minute, true)
	defer end()
	ops.readFrom(&from)
	agent, worker := net.Pipe()
	defer worker.Close()
	go io.Copy(io.Discard, worker)
	o, err := chosenSystemOrigin("", from, nil)
	if err != nil {
		t.Fatal(err)
	}
	get, done, err := o.over(ctx, agent, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	in, _, err := get(ctx, "repo/file", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() { _, err := in.Read(make([]byte, 1)); read <- err }()

	give(3, given, locks)
	if ctx.Err() != nil {
		t.Fatal("stopped with its source unchanged")
	}
	give(4, policy.Computer{}, nil)
	select {
	case err := <-read:
		if err == nil || ctx.Err() == nil {
			t.Fatal("read on", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waits for the source removed")
	}
}

// Locked while another change still reads the space as open: the exchanges
// stay closed, whichever ends last.
func TestMDMExchangeFollowsSpace(t *testing.T) {
	x := exchanging(t)
	var open atomic.Bool
	open.Store(true)
	reading, read := make(chan struct{}), make(chan struct{})
	var after atomic.Bool
	space := func() bool {
		now := open.Load()
		if !after.Swap(true) {
			close(reading)
			<-read
		}
		return now
	}
	var changes sync.WaitGroup
	changes.Go(func() { x.client.followSpace(space) })
	<-reading
	open.Store(false)
	changes.Go(func() { x.client.followSpace(space) })
	// The second would pass the first here.
	time.Sleep(20 * time.Millisecond)
	close(read)
	changes.Wait()
	if _, due := x.client.next(); due {
		t.Fatal("exchanges go on, the space locked")
	}
}

// heldLock is the lock of the imports, held; taken counts who asked for it.
type heldLock struct {
	free  chan struct{}
	asked atomic.Int32
}

func (l *heldLock) Lock()   { l.asked.Add(1); <-l.free }
func (l *heldLock) Unlock() { l.free <- struct{}{} }

// An export or an import under way, or an answer full of people, holds the
// exchanges, and so the next revocation, no longer than for one.
func TestMDMExchangeAdditionsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := exchanging(t)
		lock := &heldLock{free: make(chan struct{}, 1)}
		x.additions.lock = lock
		x.mdm.answer = func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) {
			for range 5 {
				a.Additions = append(a.Additions, []byte("noise"))
			}
		}
		before := time.Now()
		x.sync(nil)
		if held := time.Since(before); held > mdmAdditionTime || len(x.refusals()) != 0 {
			t.Errorf("held %v, %v", held, x.refusals())
		}
		lock.free <- struct{}{}
		synctest.Wait()
		lock.asked.Store(0)
		x.mdm.answer = func(_ *mdmexchangev1.Exchange, a *mdmexchangev1.Answer) { a.Additions = make([][]byte, 5000) }
		x.sync(nil)
		if n := lock.asked.Load(); n != maxMDMAdditions {
			t.Errorf("%d additions tried", n)
		}
	})
}

// Asked while the MDM answers that it is busy, nothing is shown under way
// for the hour it is left alone.
func TestMDMExchangeBusyNotShown(t *testing.T) {
	x := exchanging(t)
	c := x.client
	c.spaceMoved(true)
	x.mdm.fail = mdmBusyError{After: time.Hour}
	c.transport = askingMDM{x.web, c}
	c.once(t.Context())
	if s := c.Status(); s.Running || s.Problem != mdmSyncUnreachable {
		t.Fatalf("%+v", s)
	}
}

// askingMDM is asked for another exchange during each.
type askingMDM struct {
	*fakeWeb
	c *mdmClient
}

func (w askingMDM) Exchange(ctx context.Context, origin string, authority []byte, certificate func(*ecdsa.PublicKey) ([]byte, error), sealed []byte) ([]byte, error) {
	w.c.Sync()
	return w.fakeWeb.Exchange(ctx, origin, authority, certificate, sealed)
}
