package enrollment

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/policy"
)

func signedAddition(t *testing.T, org *orgcatest.Org, domain string, a *enrollmentv1.PersonAddition) []byte {
	t.Helper()
	payload, err := encoding.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := encoding.Marshal(&enrollmentv1.SignedEnrollment{Payload: payload,
		Signature: ed25519.Sign(org.Signer.Key, message(domain, payload)), Certificate: org.Signer.Certificate})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPersonAddition(t *testing.T) {
	org, other := orgcatest.New(), orgcatest.New()
	anchor := policy.MDMAnchor{Authorities: org.Authorities(), Computer: "poste-01"}
	document := testDocument(t, org, "poste-01", policy.MDMPerson, "p1", policy.Policy{})
	raw, err := NewPersonAddition(testPerson(t, "p1", true), document, org.Signer, anchor, testAt)
	if err != nil {
		t.Fatal(err)
	}
	a, err := ReadPersonAddition(raw, anchor, testAt)
	if err != nil || a.Person.ID != "p1" || a.Person.Name != "Lucie" || a.Person.Secrets == nil || a.Revision != 1 || !bytes.Equal(a.Policy, document) {
		t.Fatalf("not read: %v", err)
	}
	if strings.Contains(string(raw), "catalog.example.org") || strings.Contains(string(raw), "ABCDEFGHJKMNPQRSTVWXYZ01") {
		t.Fatal("secret or code in clear")
	}

	envelope := new(enrollmentv1.SignedEnrollment)
	if !canonical(raw, envelope) {
		t.Fatal("not canonical")
	}
	changed := func(change func(*enrollmentv1.SignedEnrollment)) []byte {
		e := new(enrollmentv1.SignedEnrollment)
		canonical(raw, e)
		change(e)
		out, err := encoding.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	person := testPerson(t, "p1", false)
	unnamed := testPerson(t, "p1", false)
	unnamed.Name = ""
	for name, bad := range map[string][]byte{
		"empty":         nil,
		"unknown field": append(bytes.Clone(raw), 0x78, 1),
		"oversize":      make([]byte, MaxPersonAddition+1),
		"signature": changed(func(e *enrollmentv1.SignedEnrollment) {
			e.Signature[0] ^= 1
		}),
		"payload": changed(func(e *enrollmentv1.SignedEnrollment) {
			e.Payload = bytes.Replace(e.Payload, []byte("Lucie"), []byte("Lucia"), 1)
		}),
		"without certificate":   changed(func(e *enrollmentv1.SignedEnrollment) { e.Certificate = nil }),
		"certificate of others": changed(func(e *enrollmentv1.SignedEnrollment) { e.Certificate = other.Signer.Certificate }),
		"revocation lists":      changed(func(e *enrollmentv1.SignedEnrollment) { e.RevocationLists = [][]byte{{1}} }),
		"signed by others":      signedAddition(t, other, additionDomain, &enrollmentv1.PersonAddition{Person: person, Policy: document}),
		"context of a response": signedAddition(t, org, responseDomain, &enrollmentv1.PersonAddition{Person: person, Policy: document}),
		"without person":        signedAddition(t, org, additionDomain, &enrollmentv1.PersonAddition{Policy: document}),
		"without policy":        signedAddition(t, org, additionDomain, &enrollmentv1.PersonAddition{Person: person}),
		"without name":          signedAddition(t, org, additionDomain, &enrollmentv1.PersonAddition{Person: unnamed, Policy: document}),
		"policy of another person": signedAddition(t, org, additionDomain, &enrollmentv1.PersonAddition{Person: person,
			Policy: testDocument(t, org, "poste-01", policy.MDMPerson, "p2", policy.Policy{})}),
		"policy for another computer": signedAddition(t, org, additionDomain, &enrollmentv1.PersonAddition{Person: person,
			Policy: testDocument(t, org, "poste-02", policy.MDMPerson, "p1", policy.Policy{})}),
		"policy signed by others": signedAddition(t, org, additionDomain, &enrollmentv1.PersonAddition{Person: person,
			Policy: testDocument(t, other, "poste-01", policy.MDMPerson, "p1", policy.Policy{})}),
		"not a policy": signedAddition(t, org, additionDomain, &enrollmentv1.PersonAddition{Person: person,
			Policy: testDocument(t, org, "poste-01", policy.MDMComputer, "", policy.Computer{})}),
	} {
		if _, err := ReadPersonAddition(bad, anchor, testAt); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	elsewhere := anchor
	elsewhere.Computer = "poste-02"
	if _, err := ReadPersonAddition(raw, elsewhere, testAt); err == nil {
		t.Error("read by another computer")
	}

	// What the computer would refuse is not made.
	if _, err := NewPersonAddition(person, document, other.Signer, anchor, testAt); err == nil {
		t.Error("made with a key the organization does not certify")
	}
	if _, err := NewPersonAddition(nil, document, org.Signer, anchor, testAt); err == nil {
		t.Error("made without a person")
	}
	if _, err := NewPersonAddition(unnamed, document, org.Signer, anchor, testAt); err == nil {
		t.Error("made without a name")
	}

	// Its dates, checked at the clock given.
	late := testAt
	late.Now = time.Now().AddDate(200, 0, 0)
	if _, err := ReadPersonAddition(raw, anchor, late); err == nil {
		t.Error("read once its certificate expired")
	}
}
