package enrollment

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	contract "github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

// testOrganization is an organization with an MDM whose key, a test key,
// signs both its organization file and its responses.
type testOrganization struct {
	// key is that of its MDM, which authorities, its CAs, certify.
	key         orgca.Signer
	authorities [][]byte
	file        []byte
	ca          orgca.Authority
}

func newTestOrganization(t *testing.T, now time.Time) testOrganization {
	t.Helper()
	org := orgcatest.New()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	file, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: org.Authorities(), Mdm: &enrollmentv1.Mdm{
		Origin: "https://mdm.example.org", EncryptionKey: encryption.PublicKey().Bytes(), ExchangeKey: exchange.PublicKey().Bytes(), TlsAuthorityDer: der,
	}}, org.Signer, now)
	if err != nil {
		t.Fatal(err)
	}
	return testOrganization{key: org.Signer, authorities: org.Authorities(), file: file, ca: org.Authority}
}

// config is an initial configuration of the MDM of org for computer: the
// configurations of the organization and of the computer, and a person
// with her policy, signed by its key.
func (org testOrganization) config(t *testing.T, computer string) []byte {
	t.Helper()
	sign := func(kind, person string, document any) []byte {
		data, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: computer, Kind: kind, Person: person, Revision: 1, Document: data}, org.key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	off := &policy.Setting[policy.Permission]{Value: false}
	config, err := contract.NewConfiguration(computer, [][]byte{
		sign(policy.MDMOrganization, "", policy.Organization{}),
		sign(policy.MDMComputer, "", policy.Computer{PublicName: &policy.Setting[string]{Value: "Accueil"}}),
		sign(policy.MDMPerson, "p1", policy.Policy{USB: off}),
	}, org.authorities, time.Now(), testPerson(t))
	if err != nil {
		t.Fatal(err)
	}
	return config
}

// testPerson is p1, the person of a test configuration, whose policy is
// among its documents: a computer an organization enrolls is never taken
// by whoever starts it first, so the MDM gives at least one.
func testPerson(t *testing.T) *enrollmentv1.EnrolledPerson {
	t.Helper()
	print, ok := contract.ActivationPrint("ABCD-EFGH-JKMN-PQRS-TVWX-YZ01")
	if !ok {
		t.Fatal("activation code not read")
	}
	return &enrollmentv1.EnrolledPerson{Id: "p1", Name: "Lucie", ActivationCode: print[:]}
}

// respond is the MDM: it approves request and signs its response, with
// config, or one for poste-01 when nil.
func (org testOrganization) respond(t *testing.T, request []byte, inventory string, config []byte, now, expires time.Time) []byte {
	t.Helper()
	if config == nil {
		config = org.config(t, "poste-01")
	}
	response, err := contract.NewResponse(request, sha256.Sum256(org.file), org.key, org.authorities, nil, 1, inventory, config, now, expires)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

// recordingApplier applies a configuration as osixia-atoll-agent would:
// failing fails it, as a cut in its middle.
type recordingApplier struct {
	failing bool
	applied []*contract.Configuration
}

func (a *recordingApplier) Apply(_ context.Context, response *enrollmentv1.EnrollmentResponse, config *contract.Configuration) error {
	a.applied = append(a.applied, config)
	if a.failing {
		return errors.New("cut")
	}
	return nil
}

func storeDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// isoFacts is the least a request says for its MDM to answer it.
func isoFacts() *enrollmentv1.DeviceFacts {
	return &enrollmentv1.DeviceFacts{Installation: enrollmentv1.Installation_INSTALLATION_ISO}
}

func newTestOffline(t *testing.T, dir string, apply Applier, done func(), now time.Time) *Offline {
	t.Helper()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	store.SetFacts(isoFacts)
	t.Cleanup(func() { _ = store.Close() })
	o, err := NewOffline(store, apply, done)
	if err != nil {
		t.Fatal(err)
	}
	o.now = func() time.Time { return now }
	return o
}

// key is a USB key: the files written on it.
type key struct {
	files   map[string][]byte
	removed bool
}

func (k *key) write(name string, data []byte) (string, error) {
	if k.removed {
		return "", errors.New("La clé n’a pas répondu.")
	}
	if k.files == nil {
		k.files = map[string][]byte{}
	}
	k.files[name] = bytes.Clone(data)
	return "sda1/" + name, nil
}

func TestOfflineEnrollmentByKey(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	dir := storeDir(t)
	apply := &recordingApplier{}
	done := 0
	o := newTestOffline(t, dir, apply, func() { done++ }, now)
	if o.Enrolling() {
		t.Fatal("enrolling before any organization file")
	}
	if err := o.Begin(org.file); err != nil {
		t.Fatal(err)
	}
	if !o.Enrolling() {
		t.Fatal("not enrolling once begun")
	}

	// The key is taken out during the writing: nothing changes, the same
	// request is written again.
	usb := &key{removed: true}
	if _, err := o.WriteRequest(usb.write); err == nil {
		t.Fatal("request written on a key taken out")
	}
	usb.removed = false
	path, err := o.WriteRequest(usb.write)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(path, RequestExtension) || len(usb.files) != 1 {
		t.Fatalf("request written as %q", path)
	}
	var request []byte
	for _, data := range usb.files {
		request = data
	}
	if len(request) > contract.MaxRequest {
		t.Fatalf("request of %d bytes", len(request))
	}
	if _, err := contract.VerifyRequest(request, sha256.Sum256(org.file), now); err != nil {
		t.Fatalf("MDM cannot check the request: %v", err)
	}
	digest, err := o.RequestDigest()
	if err != nil || digest != sha256.Sum256(request) {
		t.Fatalf("digest shown is not the request's: %v", err)
	}

	response := org.respond(t, request, "ATOLL-7", org.config(t, "poste-07"), now, now.Add(time.Hour))
	if err := o.Respond(context.Background(), response); err != nil {
		t.Fatal(err)
	}
	if len(apply.applied) != 1 || apply.applied[0].Anchor.Computer != "poste-07" || len(apply.applied[0].Documents) != 3 || done != 1 {
		t.Fatalf("configuration applied %d times, done %d", len(apply.applied), done)
	}
	if o.Phase() != PhaseApplied || !o.Enrolling() {
		t.Fatal("applied enrollment no longer holds the computer until it is handed over")
	}

	// Replayed: refused, nothing applied again.
	if err := o.Respond(context.Background(), response); !errors.Is(err, ErrResponse) {
		t.Fatalf("response used twice: %v", err)
	}
	if len(apply.applied) != 1 || done != 1 {
		t.Fatal("replayed response applied again")
	}
	// Another organization file once enrolled: refused.
	other := newTestOrganization(t, now)
	if err := o.Begin(other.file); err == nil {
		t.Fatal("another organization file accepted once enrolled")
	}

	// At the next start, the enrollment is over.
	o = newTestOffline(t, dir, apply, nil, now)
	if o.Phase() != PhaseApplied || o.Enrolling() {
		t.Fatal("enrollment still under way at the next start")
	}
	if err := o.Respond(context.Background(), response); err == nil {
		t.Fatal("response used again after a restart")
	}
}

func TestOfflineEnrollmentRefusesResponses(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	apply := &recordingApplier{}
	o := newTestOffline(t, storeDir(t), apply, nil, now)
	if err := o.Respond(context.Background(), []byte("x")); !errors.Is(err, ErrNoEnrollment) {
		t.Fatalf("response without enrollment: %v", err)
	}
	if err := o.Begin(org.file); err != nil {
		t.Fatal(err)
	}
	_, request, err := o.RequestFile()
	if err != nil {
		t.Fatal(err)
	}

	// Another computer, of the same organization, with its own request.
	another := newTestOffline(t, storeDir(t), apply, nil, now)
	if err := another.Begin(org.file); err != nil {
		t.Fatal(err)
	}
	_, anotherRequest, err := another.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	valid := org.respond(t, request, "ATOLL-1", nil, now, now.Add(time.Hour))
	altered := bytes.Clone(valid)
	altered[len(altered)/2] ^= 1
	oversize := make([]byte, contract.MaxResponse+1)
	copy(oversize, valid)

	cases := map[string][]byte{
		"another computer": org.respond(t, anotherRequest, "ATOLL-2", nil, now, now.Add(time.Hour)),
		"another organization": func() []byte {
			other := newTestOrganization(t, now)
			response, err := contract.NewResponse(request, sha256.Sum256(org.file), other.key, other.authorities, nil, 1, "ATOLL-3", other.config(t, "poste-01"), now, now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			return response
		}(),
		"altered":   altered,
		"oversize":  oversize,
		"malformed": []byte("not a response"),
		"empty":     nil,
		"request":   request,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if err := o.Respond(context.Background(), raw); !errors.Is(err, ErrResponse) {
				t.Fatalf("refused with %v", err)
			}
		})
	}
	t.Run("expired", func(t *testing.T) {
		o.now = func() time.Time { return now.Add(time.Hour) }
		defer func() { o.now = func() time.Time { return now } }()
		if err := o.Respond(context.Background(), valid); !errors.Is(err, ErrResponse) {
			t.Fatalf("refused with %v", err)
		}
	})
	if len(apply.applied) != 0 || o.Phase() != PhasePending {
		t.Fatal("a refused response changed the enrollment")
	}
	// The valid one still opens after all these.
	if err := o.Respond(context.Background(), valid); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineEnrollmentRefusesOrganizationFiles(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	o := newTestOffline(t, storeDir(t), &recordingApplier{}, nil, now)
	own := orgcatest.New()
	withoutMDM, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: own.Authorities()}, own.Signer, now)
	if err != nil {
		t.Fatal(err)
	}
	org := newTestOrganization(t, now)
	altered := bytes.Clone(org.file)
	altered[len(altered)-1] ^= 1
	for name, raw := range map[string][]byte{
		"without MDM": withoutMDM,
		"oversize":    append(bytes.Clone(org.file), make([]byte, MaxOrganization)...),
		"malformed":   []byte("osixia-atoll"),
		"altered":     altered,
	} {
		if err := o.Begin(raw); !errors.Is(err, ErrOrganization) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if o.Enrolling() {
		t.Fatal("enrolling after refused files")
	}
}

// A file that replaces the organization file before a response is
// accepted begins again: the former request's response no longer opens.
func TestOfflineEnrollmentFollowsAnotherOrganizationFile(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	first, second := newTestOrganization(t, now), newTestOrganization(t, now)
	o := newTestOffline(t, storeDir(t), &recordingApplier{}, nil, now)
	if err := o.Begin(first.file); err != nil {
		t.Fatal(err)
	}
	_, former, err := o.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Begin(second.file); err != nil {
		t.Fatal(err)
	}
	_, request, err := o.RequestFile()
	if err != nil || bytes.Equal(request, former) {
		t.Fatalf("request not made again: %v", err)
	}
	if _, err := contract.VerifyRequest(request, sha256.Sum256(second.file), now); err != nil {
		t.Fatal(err)
	}
	if err := o.Respond(context.Background(), first.respond(t, former, "ATOLL-1", nil, now, now.Add(time.Hour))); err == nil {
		t.Fatal("response to the former request accepted")
	}
	if err := o.Respond(context.Background(), second.respond(t, request, "ATOLL-1", nil, now, now.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
}

// A cut during the application: the response is kept, applied again at
// the next start, even once its transport has expired, then recorded.
func TestOfflineEnrollmentResumesApplication(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	dir := storeDir(t)
	apply := &recordingApplier{failing: true}
	done := 0
	o := newTestOffline(t, dir, apply, func() { done++ }, now)
	if err := o.Begin(org.file); err != nil {
		t.Fatal(err)
	}
	_, request, err := o.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	response := org.respond(t, request, "ATOLL-9", nil, now, now.Add(time.Hour))
	if err := o.Respond(context.Background(), response); err == nil {
		t.Fatal("cut application reported done")
	}
	if o.Phase() != PhaseAccepted || !o.Enrolling() || done != 0 {
		t.Fatal("cut application lost its response")
	}

	// Restart, after the response's expiry.
	later := now.Add(2 * time.Hour)
	apply.failing = false
	o = newTestOffline(t, dir, apply, func() { done++ }, later)
	if !o.Enrolling() {
		t.Fatal("not enrolling after a restart during the application")
	}
	if err := o.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(apply.applied) != 2 || done != 1 || o.Phase() != PhaseApplied {
		t.Fatalf("application not resumed: %d, done %d", len(apply.applied), done)
	}
	if err := o.Resume(context.Background()); err != nil || len(apply.applied) != 2 {
		t.Fatal("resumed twice")
	}
	state, err := o.store.read()
	if err != nil || state.InventoryId != "ATOLL-9" || len(state.AcceptedResponse) != 0 {
		t.Fatalf("applied state incomplete: %v", err)
	}
}

// The same response brought again after a cut ends its application.
func TestOfflineEnrollmentSameResponseEndsApplication(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	apply := &recordingApplier{failing: true}
	o := newTestOffline(t, storeDir(t), apply, nil, now)
	if err := o.Begin(org.file); err != nil {
		t.Fatal(err)
	}
	_, request, _ := o.RequestFile()
	response := org.respond(t, request, "ATOLL-9", nil, now, now.Add(time.Hour))
	if err := o.Respond(context.Background(), response); err == nil {
		t.Fatal("cut application reported done")
	}
	if _, _, err := o.RequestFile(); !errors.Is(err, ErrNoEnrollment) {
		t.Fatal("request still offered once a response is accepted")
	}
	other := org.respond(t, request, "ATOLL-10", org.config(t, "poste-10"), now, now.Add(time.Hour))
	if err := o.Respond(context.Background(), other); !errors.Is(err, ErrResponse) {
		t.Fatalf("another response replaced the accepted one: %v", err)
	}
	apply.failing = false
	if err := o.Respond(context.Background(), response); err != nil {
		t.Fatal(err)
	}
	if o.Phase() != PhaseApplied {
		t.Fatal("not applied")
	}
}

func TestOfflineEnrollmentWithoutApplierKeepsNothing(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	o := newTestOffline(t, storeDir(t), nil, nil, now)
	if err := o.Begin(org.file); err != nil {
		t.Fatal(err)
	}
	_, request, _ := o.RequestFile()
	response := org.respond(t, request, "ATOLL-1", nil, now, now.Add(time.Hour))
	if err := o.Respond(context.Background(), response); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("response without applier: %v", err)
	}
	if o.Phase() != PhasePending {
		t.Fatal("response kept without a way to apply it")
	}
}

// An organization file without an MDM in place of the one that began the
// enrollment: it is forgotten while no response is accepted, kept after.
func TestOfflineEnrollmentAbandon(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	dir := storeDir(t)
	apply := &recordingApplier{failing: true}
	o := newTestOffline(t, dir, apply, nil, now)
	if err := o.Begin(org.file); err != nil {
		t.Fatal(err)
	}
	if err := o.Abandon(); err != nil || o.Enrolling() {
		t.Fatalf("enrollment not abandoned: %v", err)
	}
	if o = newTestOffline(t, dir, apply, nil, now); o.Phase() != PhaseNone {
		t.Fatal("abandoned enrollment back after a restart")
	}
	if err := o.Begin(org.file); err != nil {
		t.Fatal(err)
	}
	_, request, _ := o.RequestFile()
	_ = o.Respond(context.Background(), org.respond(t, request, "ATOLL-1", nil, now, now.Add(time.Hour)))
	if err := o.Abandon(); err != nil || o.Phase() != PhaseAccepted {
		t.Fatalf("accepted enrollment abandoned: %v", err)
	}
}
