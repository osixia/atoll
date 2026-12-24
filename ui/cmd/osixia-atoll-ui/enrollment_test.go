package main

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The page knows the steps of the enrollment by their names; none, or one
// it does not know, shows no enrollment. A reading under way is told, and
// changes the view the watch follows.
func TestEnrollmentView(t *testing.T) {
	if enrollmentView(nil) != nil || enrollmentView(&agentv1.Enrollment{}) != nil || enrollmentView(&agentv1.Enrollment{Step: 99}) != nil {
		t.Fatal("an enrollment shown without a known step")
	}
	e := enrollmentView(&agentv1.Enrollment{Step: agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE, Code: "K7QM4XHP", Error: "Clé retirée trop tôt, rebranchez-la."})
	if e == nil || e.Step != "response" || e.Code != "K7QM4XHP" || e.Error != "Clé retirée trop tôt, rebranchez-la." {
		t.Fatalf("view %+v", e)
	}
	if r := enrollmentView(&agentv1.Enrollment{Step: agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE, Reading: true}); r == nil || !r.Reading || sameEnrollment(r, e) || !sameEnrollment(r, &EnrollmentView{Step: "response", Reading: true}) || !sameEnrollment(nil, nil) || sameEnrollment(r, nil) {
		t.Fatalf("reading %+v", r)
	}
	for step := range agentv1.EnrollmentStep_name {
		if step != 0 && enrollmentView(&agentv1.Enrollment{Step: agentv1.EnrollmentStep(step)}) == nil {
			t.Fatalf("step %v not shown", agentv1.EnrollmentStep(step))
		}
	}
}

// The window offers an organization file and an enrollment on our ISO only,
// even if the agent told of one (ARCHITECTURE.md 2.1, « Gestion par un
// MDM »).
func TestOrganizationOfferedOnlyOnISO(t *testing.T) {
	enrollment := &agentv1.Enrollment{Step: agentv1.EnrollmentStep_ENROLLMENT_STEP_WRITE}
	for _, c := range []struct {
		name         string
		installation agentv1.Installation
		enrollment   *agentv1.Enrollment
		mode         string
		file, shown  bool
	}{
		{"session", agentv1.Installation_INSTALLATION_SESSION, nil, startWelcome, false, false},
		{"session, enrollment told", agentv1.Installation_INSTALLATION_SESSION, enrollment, startWelcome, false, false},
		{"unknown", agentv1.Installation_INSTALLATION_UNSPECIFIED, enrollment, startWelcome, false, false},
		{"ISO", agentv1.Installation_INSTALLATION_ISO, nil, startWelcome, true, false},
		{"ISO, enrollment", agentv1.Installation_INSTALLATION_ISO, enrollment, startEnroll, true, true},
	} {
		view := VaultView{Mode: startWelcome, First: true, Welcome: true}
		view.offerOrganization(&agentv1.Response{Installation: c.installation, Persons: []*agentv1.PersonEntry{{Id: "p1"}}, Enrollment: c.enrollment})
		if view.Mode != c.mode || view.OrganizationFile != c.file || (view.Enrollment != nil) != c.shown {
			t.Errorf("%s: %+v", c.name, view)
		}
	}
	view := VaultView{Mode: vaultMissing}
	view.offerOrganization(nil)
	if view.OrganizationFile || view.Enrollment != nil {
		t.Error("offered without an agent")
	}
}
