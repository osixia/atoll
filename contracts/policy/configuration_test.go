package policy

import "testing"

// The configuration of the computer reads strictly, never a setting of a
// person; what it lets in before the opening, both without it.
func TestParseComputer(t *testing.T) {
	for data, ok := range map[string]bool{
		`{}`: true,
		`{"publicName":{"value":"PC-1","imposed":true},"beforeOpening":{"bluetoothOff":true}}`: true,
		`{"keyboardLayout":{"value":"fr"}}`:                                                    false,
		`{"publicName":{"value":" PC"}}`:                                                       false,
		`{} {}`:                                                                                false,
	} {
		if _, err := ParseComputer([]byte(data)); (err == nil) != ok {
			t.Errorf("%s: %v", data, err)
		}
	}
	if c := (Computer{}); !c.USBBeforeOpening() || !c.BluetoothBeforeOpening() {
		t.Fatal("without configuration, the keyboards and mice wait")
	}
	c, err := ParseComputer([]byte(`{"beforeOpening":{"usbOff":true}}`))
	if err != nil || c.USBBeforeOpening() || !c.BluetoothBeforeOpening() {
		t.Fatalf("USB off: %+v, %v", c.BeforeOpening, err)
	}
	if !(Computer{}).USBFallback() {
		t.Fatal("without configuration, the computer takes back its USB for its keyboards and mice")
	}
	if c, err := ParseComputer([]byte(`{"usbFallbackOff":true}`)); err != nil || c.USBFallback() {
		t.Fatalf("fallback off: %+v, %v", c, err)
	}
	if _, err := ParseComputer([]byte(`{"usbFallbackOff":"yes"}`)); err == nil {
		t.Fatal("a fallback that is not a boolean read")
	}
}
