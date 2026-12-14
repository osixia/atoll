package enrollment

import (
	"crypto/ed25519"
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgfile"
)

func TestOrganizationWithoutMDMIsNotForEnrollment(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := orgfile.Sign(&enrollmentv1.Organization{SigningKey: public}, private, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadOrganization(raw, now); err == nil {
		t.Fatal("organization without an MDM accepted for an enrollment")
	}
}
