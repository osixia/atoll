package enrollment

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/devicesign"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"google.golang.org/protobuf/proto"
)

// isoFacts is the least an MDM answers: a request from our ISO.
var isoFacts = &enrollmentv1.DeviceFacts{Installation: enrollmentv1.Installation_INSTALLATION_ISO}

func testFacts() *enrollmentv1.DeviceFacts {
	return &enrollmentv1.DeviceFacts{
		AtollVersion: "1.2.3", Installation: enrollmentv1.Installation_INSTALLATION_ISO,
		StrengthenedChain: enrollmentv1.DeviceFact_DEVICE_FACT_YES, Tpm: enrollmentv1.DeviceFact_DEVICE_FACT_YES,
		DiskEncrypted: enrollmentv1.DeviceFact_DEVICE_FACT_NO,
		Manufacturer:  "Fabricant Exemple", Model: "Portable 14 é", SerialNumber: "SN-0001",
	}
}

// What the computer says of itself is signed with the rest and read back
// as given; unknown, it stays empty.
func TestRequestFacts(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := sha256.Sum256([]byte("organization file"))
	signing, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	device, _ := kem.GenerateKey()
	given := testFacts()
	raw, err := NewRequest(org, signing, software, device.PublicKey(), given, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	given.SerialNumber = "changed after"
	req, err := VerifyRequest(raw, org, now)
	if err != nil || !proto.Equal(req.Facts, testFacts()) {
		t.Fatalf("facts: %v %v", req.GetFacts(), err)
	}

	raw, err = NewRequest(org, signing, software, device.PublicKey(), nil, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	req, err = VerifyRequest(raw, org, now)
	if err != nil || req.Facts.GetInstallation() != enrollmentv1.Installation_INSTALLATION_UNSPECIFIED ||
		req.Facts.GetTpm() != enrollmentv1.DeviceFact_DEVICE_FACT_UNSPECIFIED || req.Facts.GetSerialNumber() != "" {
		t.Fatalf("unknown facts: %v %v", req.GetFacts(), err)
	}

	// Every text at its bound, in characters of several bytes: still
	// under the bound of a request.
	full := testFacts()
	full.AtollVersion = strings.Repeat("v", MaxVersion)
	full.Manufacturer = strings.Repeat("é", MaxDeviceText/2)
	full.Model, full.SerialNumber = full.Manufacturer, strings.Repeat("S", MaxDeviceText)
	raw, err = NewRequest(org, signing, software, device.PublicKey(), full, now, now.Add(time.Hour))
	if err != nil || len(raw) > MaxRequest {
		t.Fatalf("largest request: %d bytes, %v", len(raw), err)
	}
	t.Logf("largest request: %d bytes", len(raw))
	if _, err := VerifyRequest(raw, org, now); err != nil {
		t.Fatal(err)
	}
}

// A text too long or not printable, or a value no version knows, is
// refused: by NewRequest, and by VerifyRequest even signed by the device.
func TestRequestFactsRefused(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := sha256.Sum256([]byte("organization file"))
	signing, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	device, _ := kem.GenerateKey()
	for name, change := range map[string]func(*enrollmentv1.DeviceFacts){
		"serial too long":    func(f *enrollmentv1.DeviceFacts) { f.SerialNumber = strings.Repeat("S", MaxDeviceText+1) },
		"version too long":   func(f *enrollmentv1.DeviceFacts) { f.AtollVersion = strings.Repeat("1", MaxVersion+1) },
		"line break":         func(f *enrollmentv1.DeviceFacts) { f.Model = "Portable\nApprouvé" },
		"terminal sequence":  func(f *enrollmentv1.DeviceFacts) { f.Manufacturer = "\x1b[2JExemple" },
		"direction reversed": func(f *enrollmentv1.DeviceFacts) { f.SerialNumber = "SN\u202e1000" },
		"nul":                func(f *enrollmentv1.DeviceFacts) { f.SerialNumber = "SN\x00" },
		"tab":                func(f *enrollmentv1.DeviceFacts) { f.Model = "a\tb" },
		"not utf-8":          func(f *enrollmentv1.DeviceFacts) { f.Manufacturer = "\xff\xfe" },
		"installation":       func(f *enrollmentv1.DeviceFacts) { f.Installation = 7 },
		"chain":              func(f *enrollmentv1.DeviceFacts) { f.StrengthenedChain = 3 },
		"tpm":                func(f *enrollmentv1.DeviceFacts) { f.Tpm = -1 },
		"disk":               func(f *enrollmentv1.DeviceFacts) { f.DiskEncrypted = 42 },
	} {
		t.Run(name, func(t *testing.T) {
			f := testFacts()
			change(f)
			if _, err := NewRequest(org, signing, software, device.PublicKey(), f, now, now.Add(time.Hour)); err == nil {
				t.Fatal("NewRequest accepted it")
			}
			// Signed by the device all the same: VerifyRequest refuses it.
			public, _ := signing.Public().(*ecdsa.PublicKey).Bytes()
			nonce := make([]byte, sha256.Size)
			payload, err := encoding.Marshal(&enrollmentv1.EnrollmentRequest{
				OrganizationFingerprint: org[:], Nonce: nonce, DeviceSigningKey: public,
				DeviceEncryptionKey: device.PublicKey().Bytes(), ExpiresUnix: now.Add(time.Hour).Unix(),
				DeviceKeyStorage: software, Facts: f,
			})
			if err != nil {
				// Protobuf itself refuses a string not in UTF-8, on
				// either side.
				return
			}
			signature, err := devicesign.Sign(signing, message(requestDomain, payload))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := encoding.Marshal(&enrollmentv1.SignedEnrollment{Payload: payload, Signature: signature})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyRequest(raw, org, now); err == nil {
				t.Fatal("VerifyRequest accepted it")
			}
		})
	}
}

// A fact changed after the signature, by a relay or on the key, breaks it.
func TestRequestFactsSigned(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := sha256.Sum256([]byte("organization file"))
	signing, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	device, _ := kem.GenerateKey()
	raw, err := NewRequest(org, signing, software, device.PublicKey(), testFacts(), now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	envelope := new(enrollmentv1.SignedEnrollment)
	req := new(enrollmentv1.EnrollmentRequest)
	if err := proto.Unmarshal(raw, envelope); err != nil || proto.Unmarshal(envelope.Payload, req) != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*enrollmentv1.DeviceFacts){
		"serial": func(f *enrollmentv1.DeviceFacts) { f.SerialNumber = "SN-0002" },
		"chain":  func(f *enrollmentv1.DeviceFacts) { f.StrengthenedChain = enrollmentv1.DeviceFact_DEVICE_FACT_NO },
		"disk":   func(f *enrollmentv1.DeviceFacts) { f.DiskEncrypted = enrollmentv1.DeviceFact_DEVICE_FACT_YES },
	} {
		changed := proto.Clone(req).(*enrollmentv1.EnrollmentRequest)
		change(changed.Facts)
		payload, err := encoding.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		forged, err := encoding.Marshal(&enrollmentv1.SignedEnrollment{Payload: payload, Signature: envelope.Signature})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyRequest(forged, org, now); err == nil {
			t.Fatalf("%s changed after the signature accepted", name)
		}
	}
}

// An MDM answers only a request that says it comes from our ISO
// (ARCHITECTURE.md 2.1, « Gestion par un MDM »).
func TestResponseOnlyToISO(t *testing.T) {
	now := time.Now()
	org := sha256.Sum256([]byte("organization file"))
	mdm := orgcatest.New()
	signing, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	device, _ := kem.GenerateKey()
	config := testConfiguration(t, mdm, "poste-01")
	respond := func(facts *enrollmentv1.DeviceFacts) error {
		request, err := NewRequest(org, signing, software, device.PublicKey(), facts, now, now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		_, err = NewResponse(request, org, mdm.Signer, mdm.Authorities(), nil, 1, "ATOLL-1", config, now, now.Add(time.Hour))
		return err
	}
	if err := respond(isoFacts); err != nil {
		t.Fatal("our ISO:", err)
	}
	if err := respond(&enrollmentv1.DeviceFacts{Installation: enrollmentv1.Installation_INSTALLATION_SESSION}); !errors.Is(err, ErrInstallation) {
		t.Fatal("added session:", err)
	}
	if err := respond(nil); !errors.Is(err, ErrInstallation) {
		t.Fatal("installation not said:", err)
	}
}
