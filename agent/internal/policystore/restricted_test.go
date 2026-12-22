package policystore

import (
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

// Diffusion Restreinte is off by default; the administrator sets it
// without an MDM; with one, the organisation's alone says it, locked for
// everyone, a local one no longer counting.
func TestRestrictedDistribution(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if s.RestrictedDistribution() {
		t.Fatal("on by default")
	}
	if _, err := s.SetOrganization(policy.Organization{RestrictedDistribution: true}); err != nil {
		t.Fatal(err)
	}
	if !s.RestrictedDistribution() || !s.Organization().RestrictedDistribution {
		t.Fatal("set by the administrator, not in force")
	}

	m, _ := managedStore(t)
	if _, err := m.SetOrganization(policy.Organization{RestrictedDistribution: true}); err == nil {
		t.Fatal("set locally under an MDM")
	}
	if _, err := m.InstallMDM(testAnchor, [][]byte{signed(t, policy.MDMOrganization, "", 1, nil, policy.Organization{Name: "Exemple", RestrictedDistribution: true})}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !m.RestrictedDistribution() || m.Organization().RestrictedDistribution != m.RestrictedDistribution() {
		t.Fatal("of the MDM, not in force")
	}
	if m.ShownOrganization().Locked["restrictedDistribution"] != policy.LockAll {
		t.Fatalf("not locked for everyone: %v", m.ShownOrganization().Locked)
	}
	if _, err := m.SetOrganization(policy.Organization{Name: "Exemple"}); err != policy.ErrLockedByOrganization {
		t.Fatalf("lifted locally: %v", err)
	}
	if _, err := m.InstallMDM(testAnchor, [][]byte{signed(t, policy.MDMOrganization, "", 2, nil, policy.Organization{Name: "Exemple"})}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if m.RestrictedDistribution() {
		t.Fatal("still on once the MDM lifted it")
	}
}
