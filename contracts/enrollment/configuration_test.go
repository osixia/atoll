package enrollment

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// testDocument is a document of the MDM signed by key for computer.
func testDocument(t *testing.T, key ed25519.PrivateKey, computer, kind, person string, document any) []byte {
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

func testDocuments(t *testing.T, key ed25519.PrivateKey, computer string) [][]byte {
	return [][]byte{
		testDocument(t, key, computer, policy.MDMOrganization, "", policy.Organization{}),
		testDocument(t, key, computer, policy.MDMComputer, "", policy.Computer{PublicName: &policy.Setting[string]{Value: "Accueil"}}),
		testDocument(t, key, computer, policy.MDMPerson, "p1", policy.Policy{}),
	}
}

func testConfiguration(t *testing.T, key ed25519.PrivateKey, computer string) []byte {
	t.Helper()
	raw, err := NewConfiguration(computer, testDocuments(t, key, computer), key.Public().(ed25519.PublicKey), testPerson(t, "p1", false))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestInitialConfiguration(t *testing.T) {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	docs := testDocuments(t, key, "poste-01")
	raw := testConfiguration(t, key, "poste-01")
	c, err := ReadConfiguration(raw, public)
	if err != nil || c.Anchor.Computer != "poste-01" || !bytes.Equal(c.Anchor.Key, public) || len(c.Documents) != 3 {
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
			if _, err := ReadConfiguration(raw, public); err == nil {
				t.Fatal("accepted")
			}
		})
	}

	// What the computer refuses, the MDM does not sign.
	org := sha256.Sum256([]byte("organization file"))
	now := time.Unix(1_800_000_000, 0)
	signing, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	device, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	request, err := NewRequest(org, signing, software, device.PublicKey(), nil, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewResponse(request, org, key, 1, "ATOLL-1", []byte("configuration"), now, now.Add(time.Hour)); err == nil {
		t.Fatal("signed a configuration the computer cannot read")
	}
	if _, err := NewResponse(request, org, other, 1, "ATOLL-1", raw, now, now.Add(time.Hour)); err == nil {
		t.Fatal("signed documents of another organization")
	}
	// A computer an organization enrolls is never taken by whoever
	// starts it first: no configuration without anyone.
	if _, err := NewConfiguration("poste-01", docs, public); err == nil {
		t.Fatal("configuration without anyone made")
	}
	if _, err := NewConfiguration(strings.Repeat("a", 129), nil, public); err == nil {
		t.Fatal("name too long accepted")
	}
}
