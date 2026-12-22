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

// adminKeyRequired is of the configuration of the computer alone too, and
// requires the code with the key.
func TestAdminKeyRequired(t *testing.T) {
	c, err := ParseComputer([]byte(`{"adminKeyRequired":{"value":true}}`))
	if err != nil || !c.AdminKeyRequiredOn() || !c.AdminCodeRequiredOn() {
		t.Fatalf("given: %v %v %v", c.AdminKeyRequiredOn(), c.AdminCodeRequiredOn(), err)
	}
	if c, err = ParseComputer([]byte(`{"adminKeyRequired":{"value":false}}`)); err != nil || c.AdminKeyRequiredOn() || c.AdminCodeRequiredOn() {
		t.Fatalf("off: %v", err)
	}
	if c, err = ParseComputer([]byte(`{"adminCodeRequired":{"value":true}}`)); err != nil || c.AdminKeyRequiredOn() {
		t.Fatalf("code alone: %v", err)
	}
	if _, err := ParseComputer([]byte(`{"adminKeyRequired":{"value":true},"locked":{"adminKeyRequired":"all"}}`)); err != nil {
		t.Fatalf("locked: %v", err)
	}
	if _, err := Parse([]byte(`{"adminKeyRequired":{"value":true}}`)); err == nil {
		t.Fatal("read in the policy of a person")
	}
}
