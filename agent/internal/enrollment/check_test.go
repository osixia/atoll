package enrollment

import (
	"testing"
	"time"

	contract "github.com/osixia/atoll/contracts/enrollment"
)

// Check tells the response of this computer from those of others and a
// response past its date, without keeping anything; the code follows the
// request.
func TestOfflineCheckTellsResponses(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	org := newTestOrganization(t, now)
	o := newTestOffline(t, storeDir(t), nil, nil, now)
	if err := o.Check([]byte("x")); err != ErrNoEnrollment {
		t.Fatalf("checked without an enrollment: %v", err)
	}
	if err := o.Begin(org.file); err != nil {
		t.Fatal(err)
	}
	_, request, err := o.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	other := newTestOffline(t, storeDir(t), nil, nil, now)
	if err := other.Begin(org.file); err != nil {
		t.Fatal(err)
	}
	_, otherRequest, err := other.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	mine := org.respond(t, request, "ATOLL-1", nil, now, now.Add(time.Hour))
	theirs := org.respond(t, otherRequest, "ATOLL-2", nil, now, now.Add(time.Hour))
	if err := o.Check(mine); err != nil {
		t.Fatalf("its response refused: %v", err)
	}
	if err := o.Check(theirs); err != contract.ErrForeign {
		t.Fatalf("another computer's response: %v", err)
	}
	o.now = func() time.Time { return now.Add(2 * time.Hour) }
	if err := o.Check(mine); err != contract.ErrExpired {
		t.Fatalf("expired response: %v", err)
	}
	if o.Phase() != PhasePending {
		t.Fatal("a check changed the enrollment")
	}
	code, err := o.Code()
	otherCode, _ := other.Code()
	if err != nil || len(code) != contract.CodeLength || code == otherCode {
		t.Fatalf("code %q, %q: %v", code, otherCode, err)
	}
}
