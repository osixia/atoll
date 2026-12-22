package enrollment

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
	"time"
)

func TestOfflineEnrollmentBindsRequestOrganizationAndRevision(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	expiry := now.Add(time.Hour)
	org := sha256.Sum256([]byte("organization file"))
	otherOrg := sha256.Sum256([]byte("another organization file"))
	_, signing, err := ed25519.GenerateKey(nil)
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
	request, err := NewRequest(org, signing, device.PublicKey(), now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRequest(append(bytes.Clone(request), 0x18, 1), org, now); err == nil {
		t.Fatal("accepted an unknown protobuf field")
	}
	otherRequest, err := NewRequest(org, signing, device.PublicKey(), now, expiry)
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
