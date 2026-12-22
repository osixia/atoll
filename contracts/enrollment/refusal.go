package enrollment

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
)

// The reasons a response signed by the MDM of the organization is refused,
// which the computer may tell: each wraps ErrInvalid. A response whose
// signature does not hold is ErrInvalid alone, its content being anybody's.
var (
	// ErrForeign: the response answers another request, of another
	// computer or an earlier one of this computer.
	ErrForeign = fmt.Errorf("%w : réponse à une autre demande", ErrInvalid)
	// ErrExpired: the response, or its request, is past its date by the
	// clock of the computer.
	ErrExpired = fmt.Errorf("%w : réponse expirée", ErrInvalid)
	// ErrClock: the response holds further than any could from now: the
	// clock of the computer is behind.
	ErrClock = fmt.Errorf("%w : heure de l’ordinateur", ErrInvalid)
)

// CheckResponse tells why OpenResponse would refuse raw for the request
// rawRequest, without decrypting anything: ErrInvalid before the signature
// of a key that one of authorities certifies holds (its certificate
// expired or revoked included), then ErrForeign, ErrExpired or ErrClock.
// nil does not accept it: OpenResponse checks it again, whole, before use.
func CheckResponse(raw, rawRequest []byte, organization [sha256.Size]byte, authorities [][]byte, now time.Time) error {
	resp := new(enrollmentv1.EnrollmentResponse)
	envelope, err := decode(raw, MaxResponse, resp)
	if err != nil {
		return ErrInvalid
	}
	if _, err := verifyResponse(envelope, authorities, now); err != nil {
		return ErrInvalid
	}
	// Signed by the MDM of the organization from here: its reason may be
	// told.
	digest := sha256.Sum256(rawRequest)
	if !bytes.Equal(resp.RequestDigest, digest[:]) {
		return ErrForeign
	}
	req := new(enrollmentv1.EnrollmentRequest)
	if _, err := decode(rawRequest, MaxRequest, req); err != nil || resp.Revision == 0 ||
		!validInventory(resp.InventoryId) || resp.ExpiresUnix > req.ExpiresUnix {
		return ErrInvalid
	}
	expires := time.Unix(resp.ExpiresUnix, 0)
	switch {
	case !expires.After(now):
		return ErrExpired
	case time.Unix(req.ExpiresUnix, 0).After(now.Add(MaxValidity)):
		return ErrClock
	}
	if _, err := VerifyRequest(rawRequest, organization, now); err != nil {
		return ErrInvalid
	}
	return nil
}
