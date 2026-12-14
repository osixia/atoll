package main

import "testing"

func TestOnlyEnforcedTPMProfile(t *testing.T) {
	if !confined("osixia-atoll-swtpm (enforce)\n") {
		t.Fatal("expected the enforced profile")
	}
	for _, label := range []string{
		"", "unconfined\n", "swtpm (enforce)\n", "osixia-atoll-swtpm (complain)\n",
		"osixia-atoll-swtpm//&unconfined (enforce)\n",
		"osixia-atoll-swtpm (enforce)\nother\n",
	} {
		if confined(label) {
			t.Errorf("accepted %q", label)
		}
	}
}
