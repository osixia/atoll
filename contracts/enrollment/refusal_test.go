package enrollment

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
)

// A refusal tells its reason only once the MDM of the organization signed
// the response: another request, past its date, or a clock behind.
func TestCheckResponseTellsSignedReasons(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	expiry := now.Add(time.Hour)
	org := sha256.Sum256([]byte("organization file"))
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mdm, otherMDM := orgcatest.New(), orgcatest.New()
	mdmPublic := mdm.Authorities()
	device, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	request, err := NewRequest(org, signing, enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_SOFTWARE, device.PublicKey(), isoFacts, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	otherRequest, err := NewRequest(org, signing, enrollmentv1.DeviceKeyStorage_DEVICE_KEY_STORAGE_SOFTWARE, device.PublicKey(), isoFacts, now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	response, err := NewResponse(request, org, mdm.Signer, mdmPublic, nil, 1, "ATOLL-1", testConfiguration(t, mdm, "poste-01"), now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	foreignUnsigned, err := NewResponse(otherRequest, org, otherMDM.Signer, otherMDM.Authorities(), nil, 1, "ATOLL-2", testConfiguration(t, otherMDM, "poste-02"), now, expiry)
	if err != nil {
		t.Fatal(err)
	}
	altered := bytes.Clone(response)
	altered[len(altered)-1] ^= 1
	for _, c := range []struct {
		name     string
		raw, req []byte
		now      time.Time
		want     error
	}{
		{"valid", response, request, now, nil},
		{"another request", response, otherRequest, now, ErrForeign},
		{"another MDM", foreignUnsigned, request, now, ErrInvalid},
		{"altered", altered, request, now, ErrInvalid},
		{"empty", nil, request, now, ErrInvalid},
		{"expired", response, request, expiry, ErrExpired},
		{"clock behind", response, request, now.Add(-MaxValidity), ErrClock},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := CheckResponse(c.raw, c.req, org, mdmPublic, c.now)
			if err != c.want {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Fatalf("%v does not wrap ErrInvalid", err)
			}
		})
	}
}

// The code is 8 characters of its alphabet, the same for the same digest,
// another for another request.
func TestCodeOfRequest(t *testing.T) {
	a, b := sha256.Sum256([]byte("request a")), sha256.Sum256([]byte("request b"))
	code := Code(a)
	if len(code) != CodeLength || strings.Trim(code, CodeAlphabet) != "" {
		t.Fatalf("code %q", code)
	}
	if Code(a) != code || Code(b) == code {
		t.Fatal("code not bound to the digest")
	}
	if len(CodeAlphabet) != 32 || strings.ContainsAny(CodeAlphabet, "01IO") {
		t.Fatal("ambiguous alphabet")
	}
	var zero [sha256.Size]byte
	if Code(zero) != "22222222" {
		t.Fatalf("code of zero %q", Code(zero))
	}
	ones := zero
	copy(ones[:], bytes.Repeat([]byte{0xff}, 5))
	if Code(ones) != "ZZZZZZZZ" {
		t.Fatalf("code of ones %q", Code(ones))
	}
}
