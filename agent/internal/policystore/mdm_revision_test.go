package policystore

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
)

// The revisions applied: 0 without an MDM or without a document; a person
// added here, that of the copy she holds; a new document, its own.
func TestMDMRevision(t *testing.T) {
	plain, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if r := plain.MDMRevision(policy.MDMComputer, ""); r != 0 {
		t.Fatalf("without an MDM: %d", r)
	}
	s, _ := copyStore(t)
	installDocs(t, s, signed(t, policy.MDMPerson, "p1", 4, nil, policy.Policy{WiFi: off(false)}))
	for _, c := range []struct {
		kind, person string
		want         uint64
	}{
		{policy.MDMOrganization, "", 0},
		{policy.MDMComputer, "", 1},
		{policy.MDMPerson, "p1", 4},
		{policy.MDMPerson, "p2", 1},
		{policy.MDMPerson, "p3", 0},
	} {
		if got := s.MDMRevision(c.kind, c.person); got != c.want {
			t.Errorf("%s %s: %d, want %d", c.kind, c.person, got, c.want)
		}
	}
}
