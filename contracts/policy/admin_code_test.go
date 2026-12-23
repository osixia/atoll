package policy

import "testing"

// adminCodeRequired is of the configuration of the computer alone, a
// setting of a boolean, absent off.
func TestAdminCodeRequired(t *testing.T) {
	c, err := ParseComputer([]byte(`{}`))
	if err != nil || c.AdminCodeRequiredOn() {
		t.Fatalf("absent: %v %v", c.AdminCodeRequiredOn(), err)
	}
	if c, err = ParseComputer([]byte(`{"adminCodeRequired":{"value":true}}`)); err != nil || !c.AdminCodeRequiredOn() {
		t.Fatalf("given: %v %v", c.AdminCodeRequiredOn(), err)
	}
	if c, err = ParseComputer([]byte(`{"adminCodeRequired":{"value":false}}`)); err != nil || c.AdminCodeRequiredOn() {
		t.Fatalf("off: %v %v", c.AdminCodeRequiredOn(), err)
	}
	if _, err := ParseComputer([]byte(`{"adminCodeRequired":{"value":"oui"}}`)); err == nil {
		t.Fatal("not a boolean read")
	}
	if _, err := ParseComputer([]byte(`{"adminCodeRequired":true}`)); err == nil {
		t.Fatal("bare boolean read")
	}
	if _, err := ParseComputer([]byte(`{"adminCodeRequired":{"value":true},"locked":{"adminCodeRequired":"all"}}`)); err != nil {
		t.Fatalf("locked: %v", err)
	}
	if _, err := Parse([]byte(`{"adminCodeRequired":{"value":true}}`)); err == nil {
		t.Fatal("read in the policy of a person")
	}
	if _, err := ParseOrganization([]byte(`{"adminCodeRequired":{"value":true}}`)); err == nil {
		t.Fatal("read in the configuration of the organisation")
	}
}

// localAdministration is given by the MDM alone, locked for everyone:
// refused from the administrator, left out of an import, and counting for
// nothing in a local document.
func TestLocalAdministrationByMDMAlone(t *testing.T) {
	closed, err := ParseComputer([]byte(`{"localAdministration":{"value":false,"imposed":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if ResolveComputer(closed, nil).LocalAdministrationClosed() {
		t.Fatal("closed by a local document")
	}
	forged := closed
	forged.Locked = map[string]Lock{"localAdministration": LockAll}
	if ResolveComputer(forged, nil).LocalAdministrationClosed() || ResolveComputer(forged, &MDMLayer[Computer]{}).LocalAdministrationClosed() {
		t.Fatal("closed by the marks of a local document")
	}
	for _, m := range []*MDMLayer[Computer]{nil, {}} {
		if _, err := LocalizeComputer(Computer{}, closed, m, Administer); err != ErrOnlyByMDM {
			t.Fatalf("written by the administrator: %v", err)
		}
		if next, err := LocalizeComputer(Computer{}, closed, m, Import); err != nil || next.LocalAdministration != nil {
			t.Fatalf("imported: %v %v", next.LocalAdministration, err)
		}
	}
	m := &MDMLayer[Computer]{Document: Computer{LocalAdministration: &Setting[bool]{}}, Locks: map[string]Lock{"localAdministration": LockAll}}
	now := ResolveComputer(Computer{}, m)
	if !now.LocalAdministrationClosed() {
		t.Fatal("not closed by the MDM")
	}
	if next, err := LocalizeComputer(Computer{}, now, m, Administer); err != nil || next.LocalAdministration != nil {
		t.Fatalf("written back unchanged: %v %v", next.LocalAdministration, err)
	}
	if _, err := Parse([]byte(`{"localAdministration":{"value":false}}`)); err == nil {
		t.Fatal("given in the policy of a person")
	}
}
