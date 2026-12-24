package enrollment

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const software = enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_SOFTWARE

func TestOfflineEnrollmentBindsRequestOrganizationAndRevision(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	expiry := now.Add(time.Hour)
	org := sha256.Sum256([]byte("organization file"))
	otherOrg := sha256.Sum256([]byte("another organization file"))
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mdm := orgcatest.New()
	mdmPublic := mdm.Authorities()
	device, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherDevice, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	request, err := NewRequest(org, signing, software, device.PublicKey(), isoFacts, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRequest(append(bytes.Clone(request), 0x18, 1), org, now); err == nil {
		t.Fatal("accepted an unknown protobuf field")
	}
	otherRequest, err := NewRequest(org, signing, software, device.PublicKey(), isoFacts, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	config := testConfiguration(t, mdm, "poste-01")
	response, err := NewResponse(request, org, mdm.Signer, mdmPublic, nil, 3, "ATOLL-1", config, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(response, config) || bytes.Contains(response, []byte("poste-01")) {
		t.Fatal("configuration appeared in plaintext")
	}
	metadata, got, _, err := OpenResponse(response, request, org, mdmPublic, device, 2, now)
	if err != nil || metadata.GetInventoryId() != "ATOLL-1" || !bytes.Equal(got, config) {
		t.Fatalf("response did not open: %v", err)
	}
	t.Run("organization", func(t *testing.T) {
		if _, _, _, err := OpenResponse(response, request, otherOrg, mdmPublic, device, 0, now); err == nil {
			t.Fatal("opened a response for another organization")
		}
	})
	t.Run("request", func(t *testing.T) {
		if _, _, _, err := OpenResponse(response, otherRequest, org, mdmPublic, device, 0, now); err == nil {
			t.Fatal("opened a response to another request")
		}
	})
	t.Run("device", func(t *testing.T) {
		if _, _, _, err := OpenResponse(response, request, org, mdmPublic, otherDevice, 0, now); err == nil {
			t.Fatal("opened a response for another device")
		}
	})
	t.Run("replay", func(t *testing.T) {
		if _, _, _, err := OpenResponse(response, request, org, mdmPublic, device, 3, now); err == nil {
			t.Fatal("opened an already applied revision")
		}
	})
	t.Run("expiry", func(t *testing.T) {
		if _, _, _, err := OpenResponse(response, request, org, mdmPublic, device, 0, expiry); err == nil {
			t.Fatal("opened an expired response")
		}
	})
	t.Run("integrity", func(t *testing.T) {
		altered := bytes.Clone(response)
		altered[len(altered)-1] ^= 1
		if _, _, _, err := OpenResponse(altered, request, org, mdmPublic, device, 0, now); err == nil {
			t.Fatal("opened a modified response")
		}
	})
}

// The request says where the device key is kept, signed with the rest; a
// signature has a single encoding, and only P-256 is a device key.
func TestRequestDeviceKey(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := sha256.Sum256([]byte("organization file"))
	device, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, storage := range []enrollmentv1.DeviceKeyStorage{enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_TPM, software} {
		raw, err := NewRequest(org, signing, storage, device.PublicKey(), nil, now, now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		req, err := VerifyRequest(raw, org, now)
		if err != nil || req.DeviceKeyStorage != storage {
			t.Fatalf("storage %v: %v", req.GetDeviceKeyStorage(), err)
		}
	}
	if _, err := NewRequest(org, signing, enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_UNSPECIFIED, device.PublicKey(), nil, now, now.Add(time.Hour)); err == nil {
		t.Fatal("request without storage")
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRequest(org, p384, software, device.PublicKey(), nil, now, now.Add(time.Hour)); err == nil {
		t.Fatal("request signed by a P-384 key")
	}
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRequest(org, ed, software, device.PublicKey(), nil, now, now.Add(time.Hour)); err == nil {
		t.Fatal("request signed by an Ed25519 key")
	}

	raw, err := NewRequest(org, signing, software, device.PublicKey(), nil, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	envelope := new(enrollmentv1.SignedEnrollment)
	req := new(enrollmentv1.EnrollmentRequest)
	if err := proto.Unmarshal(raw, envelope); err != nil || proto.Unmarshal(envelope.Payload, req) != nil {
		t.Fatal(err)
	}
	reseal := func(req *enrollmentv1.EnrollmentRequest, signature []byte) []byte {
		payload, err := encoding.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		out, err := encoding.Marshal(&enrollmentv1.SignedEnrollment{Payload: payload, Signature: signature})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	t.Run("storage", func(t *testing.T) {
		changed := proto.Clone(req).(*enrollmentv1.EnrollmentRequest)
		changed.DeviceKeyStorage = enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_TPM
		if _, err := VerifyRequest(reseal(changed, envelope.Signature), org, now); err == nil {
			t.Fatal("accepted a storage changed after signature")
		}
	})
	t.Run("high s", func(t *testing.T) {
		s := new(big.Int).SetBytes(envelope.Signature[32:])
		s.Sub(elliptic.P256().Params().N, s)
		other := bytes.Clone(envelope.Signature)
		s.FillBytes(other[32:])
		if _, err := VerifyRequest(reseal(req, other), org, now); err == nil {
			t.Fatal("accepted the other encoding of the signature")
		}
	})
}

// A response is signed by a key that a CA of the organization certifies,
// valid by the clock of the computer and not revoked by the lists that
// come with it, which the computer gets to keep; a key replaced by the
// same CA needs no new organization file.
func TestResponseCertificate(t *testing.T) {
	now := testNow
	expiry := now.Add(time.Hour)
	org := sha256.Sum256([]byte("organization file"))
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	request, err := NewRequest(org, signing, software, device.PublicKey(), isoFacts, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	mdm := orgcatest.New()
	authorities := mdm.Authorities()
	config := testConfiguration(t, mdm, "poste-01")
	stolen := mdm.Signer
	serial, err := orgca.SerialNumber(stolen.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	revoking, err := mdm.Authority.Revoke(big.NewInt(2), []*big.Int{serial}, now)
	if err != nil {
		t.Fatal(err)
	}
	older, err := mdm.Authority.Revoke(big.NewInt(1), nil, now)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := orgcatest.New().Authority.Revoke(big.NewInt(3), nil, now)
	if err != nil {
		t.Fatal(err)
	}
	// The stolen key cannot sign with the list that revokes it.
	if _, err := NewResponse(request, org, stolen, authorities, [][]byte{revoking}, 1, "ATOLL-1", config, now, expiry); err == nil {
		t.Fatal("signed by a revoked key")
	}
	// Signed without it, the computer that gets the list refuses it.
	unrevoked, err := NewResponse(request, org, stolen, authorities, nil, 1, "ATOLL-1", config, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	envelope := new(enrollmentv1.SignedEnrollment)
	if err := proto.Unmarshal(unrevoked, envelope); err != nil {
		t.Fatal(err)
	}
	envelope.RevocationLists = [][]byte{revoking}
	withList, _ := encoding.Marshal(envelope)
	if _, _, _, err := OpenResponse(withList, request, org, authorities, device, 0, now); err == nil {
		t.Fatal("opened a response of a revoked key")
	}
	if err := CheckResponse(withList, request, org, authorities, now); err != ErrInvalid {
		t.Fatalf("revoked key: %v", err)
	}
	// The new key of the same CA: the lists come with it, the older and
	// that of another CA left out.
	mdm.Signer = mdm.NewSigner()
	config = testConfiguration(t, mdm, "poste-01")
	response, err := NewResponse(request, org, mdm.Signer, authorities, [][]byte{revoking, older, foreign}, 1, "ATOLL-1", config, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	_, got, lists, err := OpenResponse(response, request, org, authorities, device, 0, now)
	if err != nil || len(lists) != 1 || !bytes.Equal(lists[0], revoking) {
		t.Fatalf("response of the new key: %v, %d lists", err, len(lists))
	}
	// Its documents are checked against the same lists.
	at := orgca.At{Now: now}
	if at.Lists, _, err = (*orgca.Lists)(nil).Merge(authorities, lists); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadConfiguration(got, authorities, at); err != nil {
		t.Fatalf("documents of the new key refused: %v", err)
	}
	// A document of the stolen key in it is refused.
	stale := testDocument(t, &orgcatest.Org{Authority: mdm.Authority, Signer: stolen}, "poste-01", policy.MDMPerson, "p1", policy.Policy{})
	c := new(enrollmentv1.InitialConfiguration)
	if err := proto.Unmarshal(got, c); err != nil {
		t.Fatal(err)
	}
	c.Documents[2] = stale
	raw, _ := encoding.Marshal(c)
	if _, err := ReadConfiguration(raw, authorities, at); err == nil {
		t.Fatal("document of a revoked key accepted")
	}
	// Its certificate expired by the clock of the computer.
	short, err := mdm.Authority.NewSigner("MDM", now.Add(-time.Hour), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	expiring, err := NewResponse(request, org, short, authorities, nil, 1, "ATOLL-1", config, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := OpenResponse(expiring, request, org, authorities, device, 0, now.Add(2*time.Minute)); err == nil {
		t.Fatal("opened a response of an expired key")
	}
	// A request carries no certificate.
	reqEnvelope := new(enrollmentv1.SignedEnrollment)
	if err := proto.Unmarshal(request, reqEnvelope); err != nil {
		t.Fatal(err)
	}
	reqEnvelope.Certificate = mdm.Signer.Certificate
	withCertificate, _ := encoding.Marshal(reqEnvelope)
	if _, err := VerifyRequest(withCertificate, org, now); err == nil {
		t.Fatal("request with a certificate accepted")
	}
}

// A field or a value of enumeration the contract does not describe is
// refused in a message held by another as at the top, though its encoding
// is canonical: in a request, a configuration and an addition.
func TestCanonicalRefusesUnknownInside(t *testing.T) {
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
	extended := func(m proto.Message) { m.ProtoReflect().SetUnknown(unknown) }
	person, sealed, facts := testPerson(t, "p1", true), testPerson(t, "p1", true), &enrollmentv1.DeviceFacts{}
	extended(person)
	extended(sealed.Secrets)
	extended(facts)
	for name, m := range map[string]proto.Message{
		"facts of a request":           &enrollmentv1.EnrollmentRequest{Facts: facts},
		"enumeration of a request":     &enrollmentv1.EnrollmentRequest{Facts: &enrollmentv1.DeviceFacts{Tpm: 77}},
		"person of a configuration":    &enrollmentv1.InitialConfiguration{People: []*enrollmentv1.EnrolledPerson{person}},
		"secrets of a configuration":   &enrollmentv1.InitialConfiguration{People: []*enrollmentv1.EnrolledPerson{sealed}},
		"person of an addition":        &enrollmentv1.PersonAddition{Person: person},
		"secrets of a person addition": &enrollmentv1.PersonAddition{Person: sealed},
	} {
		raw, err := encoding.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if canonical(raw, m.ProtoReflect().New().Interface()) {
			t.Errorf("%s: accepted", name)
		}
	}
}
