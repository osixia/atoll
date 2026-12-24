package enrollment

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/policy"
)

// testNow is the clock of the computer in these tests.
var testNow = time.Unix(1_800_000_000, 0)

// testAt checks documents as they come at testNow.
var testAt = orgca.At{Now: testNow}

// testDocument is a document of the MDM signed by the key of org for
// computer.
func testDocument(t *testing.T, org *orgcatest.Org, computer, kind, person string, document any) []byte {
	t.Helper()
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.SignMDM(policy.MDMDocument{Computer: computer, Kind: kind, Person: person, Revision: 1, Document: data}, org.Signer)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testDocuments(t *testing.T, org *orgcatest.Org, computer string) [][]byte {
	return [][]byte{
		testDocument(t, org, computer, policy.MDMOrganization, "", policy.Organization{}),
		testDocument(t, org, computer, policy.MDMComputer, "", policy.Computer{PublicName: &policy.Setting[string]{Value: "Accueil"}}),
		testDocument(t, org, computer, policy.MDMPerson, "p1", policy.Policy{}),
	}
}

func testConfiguration(t *testing.T, org *orgcatest.Org, computer string) []byte {
	t.Helper()
	raw, err := NewConfiguration(computer, testDocuments(t, org, computer), org.Authorities(), testNow, testPerson(t, "p1", false))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestInitialConfiguration(t *testing.T) {
	key, other := orgcatest.New(), orgcatest.New()
	public := key.Authorities()
	docs := testDocuments(t, key, "poste-01")
	raw := testConfiguration(t, key, "poste-01")
	c, err := ReadConfiguration(raw, public, testAt)
	if err != nil || c.Anchor.Computer != "poste-01" || !c.Anchor.Same(policy.MDMAnchor{Authorities: public, Computer: "poste-01"}) || len(c.Documents) != 3 {
		t.Fatalf("configuration not read: %v", err)
	}
	encode := func(c *enrollmentv1.InitialConfiguration) []byte {
		raw, err := encoding.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	people := []*enrollmentv1.EnrolledPerson{testPerson(t, "p1", false)}
	big := make([][]byte, MaxDocuments+1)
	for i := range big {
		big[i] = []byte{1}
	}
	for name, raw := range map[string][]byte{
		"another organization": encode(&enrollmentv1.InitialConfiguration{Computer: "poste-01", Documents: testDocuments(t, other, "poste-01"), People: people}),
		"another computer":     encode(&enrollmentv1.InitialConfiguration{Computer: "poste-02", Documents: docs, People: people}),
		"invalid name":         encode(&enrollmentv1.InitialConfiguration{Computer: "poste 01", Documents: docs, People: people}),
		"twice":                encode(&enrollmentv1.InitialConfiguration{Computer: "poste-01", Documents: append(docs, docs[2]), People: people}),
		"without computer":     encode(&enrollmentv1.InitialConfiguration{Computer: "poste-01", Documents: [][]byte{docs[0], docs[2]}, People: people}),
		"without organization": encode(&enrollmentv1.InitialConfiguration{Computer: "poste-01", Documents: docs[1:], People: people}),
		"too many documents":   encode(&enrollmentv1.InitialConfiguration{Computer: "poste-01", Documents: big, People: people}),
		"unknown field":        append(bytes.Clone(raw), 0x18, 1),
		"without person":       encode(&enrollmentv1.InitialConfiguration{Computer: "poste-01", Documents: docs}),
		"oversize":             encode(&enrollmentv1.InitialConfiguration{Computer: "poste-01", Documents: append(docs, make([]byte, MaxConfiguration)), People: people}),
		"empty":                nil,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadConfiguration(raw, public, testAt); err == nil {
				t.Fatal("accepted")
			}
		})
	}

	// What the computer refuses, the MDM does not sign.
	org := sha256.Sum256([]byte("organization file"))
	now := testNow
	signing, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	device, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	request, err := NewRequest(org, signing, software, device.PublicKey(), isoFacts, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewResponse(request, org, key.Signer, public, nil, 1, "ATOLL-1", []byte("configuration"), now, now.Add(time.Hour)); err == nil {
		t.Fatal("signed a configuration the computer cannot read")
	}
	if _, err := NewResponse(request, org, other.Signer, other.Authorities(), nil, 1, "ATOLL-1", raw, now, now.Add(time.Hour)); err == nil {
		t.Fatal("signed documents of another organization")
	}
	if _, err := NewResponse(request, org, other.Signer, public, nil, 1, "ATOLL-1", raw, now, now.Add(time.Hour)); err == nil {
		t.Fatal("signed by a key the organization does not certify")
	}
	// A computer an organization enrolls is never taken by whoever
	// starts it first: no configuration without anyone.
	if _, err := NewConfiguration("poste-01", docs, public, now); err == nil {
		t.Fatal("configuration without anyone made")
	}
	if _, err := NewConfiguration(strings.Repeat("a", 129), nil, public, now); err == nil {
		t.Fatal("name too long accepted")
	}
}
