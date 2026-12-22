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
	mdmPublic, mdmPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	device, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherDevice, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	request, err := NewRequest(org, signing, software, device.PublicKey(), nil, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRequest(append(bytes.Clone(request), 0x18, 1), org, now); err == nil {
		t.Fatal("accepted an unknown protobuf field")
	}
	otherRequest, err := NewRequest(org, signing, software, device.PublicKey(), nil, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	config := testConfiguration(t, mdmPrivate, "poste-01")
	response, err := NewResponse(request, org, mdmPrivate, 3, "ATOLL-1", config, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(response, config) || bytes.Contains(response, []byte("poste-01")) {
		t.Fatal("configuration appeared in plaintext")
	}
	metadata, got, err := OpenResponse(response, request, org, mdmPublic, device, 2, now)
	if err != nil || metadata.GetInventoryId() != "ATOLL-1" || !bytes.Equal(got, config) {
		t.Fatalf("response did not open: %v", err)
	}
	t.Run("organization", func(t *testing.T) {
		if _, _, err := OpenResponse(response, request, otherOrg, mdmPublic, device, 0, now); err == nil {
			t.Fatal("opened a response for another organization")
		}
	})
	t.Run("request", func(t *testing.T) {
		if _, _, err := OpenResponse(response, otherRequest, org, mdmPublic, device, 0, now); err == nil {
			t.Fatal("opened a response to another request")
		}
	})
	t.Run("device", func(t *testing.T) {
		if _, _, err := OpenResponse(response, request, org, mdmPublic, otherDevice, 0, now); err == nil {
			t.Fatal("opened a response for another device")
		}
	})
	t.Run("replay", func(t *testing.T) {
		if _, _, err := OpenResponse(response, request, org, mdmPublic, device, 3, now); err == nil {
			t.Fatal("opened an already applied revision")
		}
	})
	t.Run("expiry", func(t *testing.T) {
		if _, _, err := OpenResponse(response, request, org, mdmPublic, device, 0, expiry); err == nil {
			t.Fatal("opened an expired response")
		}
	})
	t.Run("integrity", func(t *testing.T) {
		altered := bytes.Clone(response)
		altered[len(altered)-1] ^= 1
		if _, _, err := OpenResponse(altered, request, org, mdmPublic, device, 0, now); err == nil {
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
