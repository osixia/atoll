package policy

import "testing"

// Diffusion Restreinte is a key of the document of the organisation, off
// when absent, read strictly; no person policy carries it.
func TestRestrictedDistribution(t *testing.T) {
	o, err := ParseOrganization([]byte(`{}`))
	if err != nil || o.RestrictedDistribution {
		t.Fatalf("default: %v %+v", err, o)
	}
	if o, err = ParseOrganization([]byte(`{"restrictedDistribution":true}`)); err != nil || !o.RestrictedDistribution {
		t.Fatalf("on: %v %+v", err, o)
	}
	if _, err := ParseOrganization([]byte(`{"restrictedDistribution":"oui"}`)); err == nil {
		t.Fatal("not a boolean accepted")
	}
	if _, err := Parse([]byte(`{"restrictedDistribution":true}`)); err == nil {
		t.Fatal("in the policy of a person")
	}
	if _, err := ParseComputer([]byte(`{"restrictedDistribution":true}`)); err == nil {
		t.Fatal("in the configuration of the computer")
	}
}

func TestValidMDMPerson(t *testing.T) {
	for id, want := range map[string]bool{"p1": true, "": false, "P1": false, "lucie martin": false, "a/b": false} {
		if ValidMDMPerson(id) != want {
			t.Errorf("%q: %v", id, !want)
		}
	}
}
