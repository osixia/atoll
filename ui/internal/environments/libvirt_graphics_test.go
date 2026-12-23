package environments

import "testing"

func TestGraphics3DStartChoice(t *testing.T) {
	l := &Libvirt{Graphics3D: func(id string) (bool, bool) { return id == "enabled", id != "unset" }}
	if l.startRequest("unset").Graphics_3D != nil {
		t.Fatal("an absent choice would override a policy proposal")
	}
	for _, id := range []string{"enabled", "disabled"} {
		if v := l.startRequest(id).Graphics_3D; v == nil || *v != (id == "enabled") {
			t.Fatalf("lost choice for %s", id)
		}
	}
}

func TestSecureBootStartChoice(t *testing.T) {
	l := &Libvirt{SecureBoot: func(id string) (bool, bool) { return id == "enabled", id != "unset" }}
	for _, id := range []string{"enabled", "disabled", "unset"} {
		if r := l.startRequest(id); r.ManagedSecureBoot != (id == "enabled") || r.ManagedSecureBootChosen != (id != "unset") {
			t.Fatalf("choice for %s: %v, chosen %v", id, r.ManagedSecureBoot, r.ManagedSecureBootChosen)
		}
	}
}
