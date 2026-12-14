package policy

import (
	"strings"
	"testing"
)

func TestValidatePublicName(t *testing.T) {
	for _, name := range []string{"", "osixia-laptop", "PC-0423", "Poste d’accueil", strings.Repeat("é", MaxPublicName)} {
		if err := ValidatePublicName(name); err != nil {
			t.Errorf("%q refused: %v", name, err)
		}
	}
	for _, name := range []string{" osixia", "osixia ", "a\nb", "a‮b", strings.Repeat("a", MaxPublicName+1), "\xff"} {
		if ValidatePublicName(name) == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

func TestPublicNameImposed(t *testing.T) {
	if (Computer{}).PublicNameImposed() {
		t.Error("imposed without a name")
	}
	if (Computer{PublicName: &Setting[string]{Value: "PC-1"}}).PublicNameImposed() {
		t.Error("a proposed name is imposed")
	}
	if !(Computer{PublicName: &Setting[string]{Value: "PC-1"}, Imposed: true}).PublicNameImposed() {
		t.Error("imposing everything leaves the name")
	}
}
