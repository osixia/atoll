package enrollment

import (
	"crypto/sha256"
	"time"

	contract "github.com/osixia/atoll/contracts/enrollment"
	"github.com/osixia/atoll/contracts/orgfile"
)

// The files of an offline enrollment on a key (ARCHITECTURE.md 6.0,
// « Fichiers et vérifications »).
const (
	OrganizationExtension = contract.OrganizationExtension
	RequestExtension      = contract.RequestExtension
	ResponseExtension     = contract.ResponseExtension
	MaxResponse           = contract.MaxResponse
)

const MaxOrganization = orgfile.Max

// ReadOrganization checks an organization file presented by the operator
// for an enrollment: signed, and naming an MDM. The caller must enforce
// that the device is new before accepting it.
func ReadOrganization(raw []byte, now time.Time) (*orgfile.File, [sha256.Size]byte, error) {
	file, err := orgfile.Accept(raw, now)
	if err != nil || file.Mdm == nil {
		return nil, [sha256.Size]byte{}, contract.ErrInvalid
	}
	return file, file.Fingerprint, nil
}
