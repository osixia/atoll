package enrollment

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
	contract "github.com/osixia/atoll/contracts/enrollment"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// The initial configuration of a response, applied: its documents
// installed as the MDM's (ARCHITECTURE.md 6.0, « Fichiers et
// vérifications »).

// enrolling is a new computer: its policy store, in dir, and its
// enrollment, begun with org, its request written.
type enrolling struct {
	policies  *policystore.Store
	policyDir string
	dir       string
	o         *Offline
	request   []byte
}

func newEnrolling(t *testing.T, org testOrganization, now time.Time) *enrolling {
	t.Helper()
	e := &enrolling{policyDir: t.TempDir(), dir: storeDir(t)}
	e.open(t, nil, now)
	if err := e.o.Begin(org.file); err != nil {
		t.Fatal(err)
	}
	_, request, err := e.o.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	e.request = request
	return e
}

// open opens the computer again, as at a start; wrap, when not nil, stands
// between the enrollment and the policy store.
func (e *enrolling) open(t *testing.T, wrap func(Installer) Installer, now time.Time) {
	t.Helper()
	policies, err := policystore.Open(e.policyDir)
	if err != nil {
		t.Fatal(err)
	}
	e.policies = policies
	var installer Installer = policies
	if wrap != nil {
		installer = wrap(installer)
	}
	e.o = newTestOffline(t, e.dir, InstallDocuments(installer), nil, now)
}

// cut is an installer cut before or after it installs.
type cut struct {
	Installer
	after bool
}

func (c cut) InstallMDM(anchor policy.MDMAnchor, documents, lists [][]byte, now time.Time) (bool, error) {
	if c.after {
		if _, err := c.Installer.InstallMDM(anchor, documents, lists, now); err != nil {
			return false, err
		}
	}
	return false, errors.New("cut")
}

// installed checks the documents of org.config installed for poste-01.
func installed(t *testing.T, policies *policystore.Store) {
	t.Helper()
	if !policies.Managed() {
		t.Fatal("computer not managed by the MDM")
	}
	if c := policies.ShownComputer(); c.PublicName == nil || c.PublicName.Value != "Accueil" {
		t.Fatalf("configuration of the computer not installed: %+v", c.PublicName)
	}
	if p := policies.Effective("p1"); p.USB == nil || p.USB.Value {
		t.Fatalf("policy of the person not installed: %+v", p.USB)
	}
}

func TestOfflineEnrollmentInstallsDocuments(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	e := newEnrolling(t, org, now)
	response := org.respond(t, e.request, "ATOLL-7", nil, now, now.Add(time.Hour))
	if bytes.Contains(response, []byte("Accueil")) || bytes.Contains(response, []byte("poste-01")) {
		t.Fatal("initial configuration in clear in the response")
	}
	if _, err := e.o.Identity(); !errors.Is(err, ErrNoEnrollment) {
		t.Fatal("identity before the enrollment:", err)
	}
	if err := e.o.Respond(context.Background(), response); err != nil {
		t.Fatal(err)
	}
	installed(t, e.policies)

	// At the next start: kept, the identity with it.
	e.open(t, nil, now)
	installed(t, e.policies)
	state, err := e.o.store.read()
	if err != nil || state.InventoryId != "ATOLL-7" || state.Computer != "poste-01" || e.o.Phase() != PhaseApplied {
		t.Fatalf("identity not kept: %v", err)
	}
	id, err := e.o.Identity()
	if err != nil || id.Computer != "poste-01" || id.Inventory != "ATOLL-7" || id.Request != sha256.Sum256(e.request) || id.Signer == nil {
		t.Fatalf("identity: %+v %v", id, err)
	}
}

// The response of one computer, brought to another: it does not open
// there, and nothing of it is installed.
func TestOfflineEnrollmentConfigurationOnlyForItsComputer(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	first, second := newEnrolling(t, org, now), newEnrolling(t, org, now)
	response := org.respond(t, first.request, "ATOLL-1", nil, now, now.Add(time.Hour))
	if err := second.o.Respond(context.Background(), response); !errors.Is(err, ErrResponse) {
		t.Fatalf("response of another computer: %v", err)
	}
	if second.policies.Managed() || second.o.Phase() != PhasePending {
		t.Fatal("response of another computer applied")
	}
	// Its configuration does not open with the other computer's key.
	state, err := second.o.store.read()
	if err != nil {
		t.Fatal(err)
	}
	other, err := kem.NewPrivateKey(state.DeviceEncryptionPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := contract.OpenResponse(response, first.request, sha256.Sum256(org.file), org.authorities, other, 0, now); err == nil {
		t.Fatal("configuration opened by another computer")
	}
	if err := first.o.Respond(context.Background(), response); err != nil {
		t.Fatal(err)
	}
	installed(t, first.policies)
}

// forge is a response that NewResponse would not sign: the MDM key of org
// seals config for the request as it is, unchecked, as a faulty or hostile
// MDM would.
func forge(t *testing.T, org testOrganization, request, config []byte, expires time.Time) []byte {
	t.Helper()
	envelope, req := new(enrollmentv1.SignedEnrollment), new(enrollmentv1.EnrollmentRequest)
	if err := proto.Unmarshal(request, envelope); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(envelope.Payload, req); err != nil {
		t.Fatal(err)
	}
	public, err := kem.NewPublicKey(req.DeviceEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(request)
	const domain = "osixia-atoll enrollment response v1\x00"
	sealed, err := hpke.Seal(public, hpke.HKDFSHA256(), hpke.AES256GCM(), append([]byte(domain), digest[:]...), config)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := encoding.Marshal(&enrollmentv1.EnrollmentResponse{
		RequestDigest: digest[:], Revision: 1, InventoryId: "ATOLL-1", ExpiresUnix: expires.Unix(), EncryptedConfiguration: sealed,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := encoding.Marshal(&enrollmentv1.SignedEnrollment{Payload: payload, Signature: ed25519.Sign(org.key.Key, append([]byte(domain), payload...)), Certificate: org.key.Certificate})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signedBy(t *testing.T, key orgca.Signer, computer, kind, person string, document any) []byte {
	t.Helper()
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: computer, Kind: kind, Person: person, Revision: 1, Document: data}, key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A response signed by the MDM whose configuration does not hold is
// refused before it is kept: a document for another organization or
// another computer, a configuration too large or without anyone.
func TestOfflineEnrollmentRefusesConfigurations(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org, other := newTestOrganization(t, now), newTestOrganization(t, now)
	e := newEnrolling(t, org, now)
	configuration := func(documents ...[]byte) []byte {
		raw, err := encoding.Marshal(&enrollmentv1.InitialConfiguration{Computer: "poste-01", Documents: documents, People: []*enrollmentv1.EnrolledPerson{testPerson(t)}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	organization := signedBy(t, org.key, "poste-01", policy.MDMOrganization, "", policy.Organization{})
	computer := signedBy(t, org.key, "poste-01", policy.MDMComputer, "", policy.Computer{})
	for name, config := range map[string][]byte{
		"another organization": configuration(organization, computer,
			signedBy(t, other.key, "poste-01", policy.MDMPerson, "p1", policy.Policy{})),
		"another computer": configuration(organization, computer,
			signedBy(t, org.key, "poste-02", policy.MDMPerson, "p1", policy.Policy{})),
		"without the computer": configuration(organization),
		"not a configuration":  []byte("configuration"),
		"too large":            configuration(organization, computer, make([]byte, contract.MaxConfiguration)),
		"without anyone": func() []byte {
			raw, err := encoding.Marshal(&enrollmentv1.InitialConfiguration{Computer: "poste-01", Documents: [][]byte{organization, computer,
				signedBy(t, org.key, "poste-01", policy.MDMPerson, "p1", policy.Policy{})}})
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if err := e.o.Respond(context.Background(), forge(t, org, e.request, config, now.Add(time.Hour))); !errors.Is(err, ErrResponse) {
				t.Fatalf("refused with %v", err)
			}
			if e.policies.Managed() || e.o.Phase() != PhasePending {
				t.Fatal("refused configuration kept or applied")
			}
		})
	}
	// Forged right, it applies: what is refused above is the configuration.
	if err := e.o.Respond(context.Background(), forge(t, org, e.request, org.config(t, "poste-01"), now.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	installed(t, e.policies)
}

// A cut during the application, before or after the documents are
// installed: the response is kept, and the next start ends it, the
// documents installed once.
func TestOfflineEnrollmentResumesInstallation(t *testing.T) {
	for _, after := range []bool{false, true} {
		now := time.Unix(1_800_000_000, 0)
		org := newTestOrganization(t, now)
		e := newEnrolling(t, org, now)
		e.open(t, func(i Installer) Installer { return cut{Installer: i, after: after} }, now)
		response := org.respond(t, e.request, "ATOLL-9", nil, now, now.Add(time.Hour))
		if err := e.o.Respond(context.Background(), response); err == nil {
			t.Fatal("cut application reported done")
		}
		if e.o.Phase() != PhaseAccepted || !e.o.Enrolling() {
			t.Fatal("cut application lost its response")
		}
		if e.policies.Managed() != after {
			t.Fatalf("cut after %v: managed %v", after, e.policies.Managed())
		}

		// The next start, the response expired meanwhile.
		later := now.Add(2 * time.Hour)
		e.open(t, nil, later)
		if err := e.o.Resume(context.Background()); err != nil {
			t.Fatal(err)
		}
		if e.o.Phase() != PhaseApplied {
			t.Fatal("application not resumed")
		}
		installed(t, e.policies)
		state, err := e.o.store.read()
		if err != nil || state.Computer != "poste-01" || state.InventoryId != "ATOLL-9" || len(state.AcceptedResponse) != 0 {
			t.Fatalf("applied state incomplete: %v", err)
		}
		e.open(t, nil, later)
		installed(t, e.policies)
	}
}

// The revocation lists that come with a response (ARCHITECTURE.md 6.0,
// « Autorités »): a key they revoke signs no response the computer
// accepts; those of the response kept with its documents, after a cut
// too, so that the documents of the revoked key that follow are refused.
func TestOfflineEnrollmentKeepsRevocationLists(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	stolen := org.key
	serial, err := orgca.SerialNumber(stolen.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	revoking, err := org.ca.Revoke(big.NewInt(1), []*big.Int{serial}, now)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnrolling(t, org, now)
	// The thief's response, the list beside it on the key: refused.
	thief, err := contract.NewResponse(e.request, sha256.Sum256(org.file), stolen, org.authorities, nil, 1, "ATOLL-1", org.config(t, "poste-01"), now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	envelope := new(enrollmentv1.SignedEnrollment)
	if err := proto.Unmarshal(thief, envelope); err != nil {
		t.Fatal(err)
	}
	envelope.RevocationLists = [][]byte{revoking}
	thief, _ = encoding.Marshal(envelope)
	if err := e.o.Respond(context.Background(), thief); !errors.Is(err, ErrResponse) {
		t.Fatalf("response of a revoked key: %v", err)
	}
	// The organization's, by its new key, the list with it, cut once
	// installed: the next start ends it, the list kept.
	org.key, err = org.ca.NewSigner("MDM", time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	response, err := contract.NewResponse(e.request, sha256.Sum256(org.file), org.key, org.authorities, [][]byte{revoking}, 1, "ATOLL-1", org.config(t, "poste-01"), now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	e.open(t, func(i Installer) Installer { return cut{Installer: i, after: true} }, now)
	if err := e.o.Respond(context.Background(), response); err == nil {
		t.Fatal("cut application reported done")
	}
	// Resumed later, the key that signed it expired: the time it was
	// accepted holds.
	e.open(t, nil, now.Add(48*time.Hour))
	if err := e.o.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	installed(t, e.policies)
	stale := signedBy(t, stolen, "poste-01", policy.MDMComputer, "", policy.Computer{})
	anchor := policy.MDMAnchor{Authorities: org.authorities, Computer: "poste-01"}
	if _, err := e.policies.InstallMDM(anchor, [][]byte{stale}, nil, now); err == nil {
		t.Fatal("the list of the response was not kept")
	}
}
