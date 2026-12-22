package enrollment

import (
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/orgfile"
)

func TestOrganizationWithoutMDMIsNotForEnrollment(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := orgcatest.New()
	raw, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: org.Authorities()}, org.Signer, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadOrganization(raw, now); err == nil {
		t.Fatal("organization without an MDM accepted for an enrollment")
	}
}
