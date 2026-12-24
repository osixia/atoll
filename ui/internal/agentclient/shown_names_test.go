package agentclient

import (
	"testing"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The names of an export are those its maker chose: what moves the text or
// shows nothing never reaches the list to choose from.
func TestNamesOfAnExportCleaned(t *testing.T) {
	const tricky = "Maison\u202egnp.\u200b"
	s := shownSelection(&agentv1.TransferSelection{People: []*agentv1.TransferPerson{{Key: "p1", Name: tricky,
		IsletNames: map[string]string{"travail": tricky}, SecretNames: map[string]string{"wifi:1": tricky}}}})
	p := s.People[0]
	for _, name := range []string{p.Name, p.IsletNames["travail"], p.SecretNames["wifi:1"]} {
		if name != "Maisongnp." {
			t.Errorf("shown %q", name)
		}
	}
	if p.Key != "p1" || shownSelection(nil) != nil {
		t.Fatal("more than the names changed")
	}
}
