package policy

import (
	"errors"
	"slices"
	"testing"
)

// The configuration of the computer reads strictly, never a setting of a
// person; what it lets in before the opening, both without it.
func TestParseComputer(t *testing.T) {
	for data, ok := range map[string]bool{
		`{}`: true,
		`{"publicName":{"value":"PC-1","imposed":true},"beforeOpening":{"value":{"bluetoothOff":true}}}`: true,
		`{"beforeOpening":{"bluetoothOff":true}}`:                                              false,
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
	c, err := ParseComputer([]byte(`{"beforeOpening":{"value":{"usbOff":true},"imposed":true}}`))
	if err != nil || c.USBBeforeOpening() || !c.BluetoothBeforeOpening() {
		t.Fatalf("USB off: %+v, %v", c.BeforeOpening, err)
	}
	if !(Computer{}).USBFallback() {
		t.Fatal("without configuration, the computer takes back its USB for its keyboards and mice")
	}
	if c, err := ParseComputer([]byte(`{"usbFallbackOff":{"value":true}}`)); err != nil || c.USBFallback() {
		t.Fatalf("fallback off: %+v, %v", c, err)
	}
	if _, err := ParseComputer([]byte(`{"usbFallbackOff":true}`)); err == nil {
		t.Fatal("a fallback in the former form read")
	}
}

// What the computer lets in before the opening, its USB fallback and its
// forbidden modules, imposed or by default as every setting: the MDM locks
// each at its three levels; the administrator imposes over a lock for the
// person, changes and lifts what he imposed, never what is locked for
// everyone.
func TestComputerSettingsImposedOrDefault(t *testing.T) {
	usbOff := &Setting[BeforeOpening]{Value: BeforeOpening{USBOff: true}}
	fallbackOff := &Setting[bool]{Value: true}
	modules := &Setting[[]string]{Value: []string{"usb_storage"}}
	mdm := Computer{BeforeOpening: usbOff, USBFallbackOff: fallbackOff, BlockedModules: modules}
	imposed := Computer{
		BeforeOpening:  &Setting[BeforeOpening]{Value: BeforeOpening{}, Imposed: true},
		USBFallbackOff: &Setting[bool]{Value: false, Imposed: true},
		BlockedModules: &Setting[[]string]{Value: []string{"firewire_core"}, Imposed: true},
	}
	given := func(c Computer) bool {
		return !c.USBBeforeOpening() && !c.USBFallback() && slices.Equal(c.Modules(), []string{"usb_storage"})
	}
	administrators := func(c Computer) bool {
		return c.USBBeforeOpening() && c.USBFallback() && slices.Equal(c.Modules(), []string{"firewire_core"})
	}
	keys := []string{"beforeOpening", "usbFallbackOff", "blockedModules"}
	locks := func(lock Lock) map[string]Lock {
		m := map[string]Lock{}
		for _, key := range keys {
			m[key] = lock
		}
		return m
	}
	// Free: the MDM's a default, the administrator's over it.
	free := &MDMLayer[Computer]{Document: mdm}
	if c := ResolveComputer(Computer{}, free); !given(c) || c.Locked != nil {
		t.Fatalf("free, nothing local: %+v", c)
	}
	if c := ResolveComputer(imposed, free); !administrators(c) {
		t.Fatalf("free, imposed by the administrator: %+v", c)
	}
	// Locked for the person: the administrator's default gives way, what he
	// imposes does not.
	person := &MDMLayer[Computer]{Document: mdm, Locks: locks(LockPerson)}
	byDefault := Computer{BeforeOpening: &Setting[BeforeOpening]{}, USBFallbackOff: &Setting[bool]{}, BlockedModules: &Setting[[]string]{Value: []string{"firewire_core"}}}
	if c := ResolveComputer(byDefault, person); !given(c) || !c.BeforeOpening.Imposed || c.Locked["blockedModules"] != LockPerson {
		t.Fatalf("locked for the person, a default of the administrator: %+v", c)
	}
	shown := ResolveComputer(Computer{}, person)
	asked := shown
	asked.BeforeOpening, asked.USBFallbackOff, asked.BlockedModules = imposed.BeforeOpening, imposed.USBFallbackOff, imposed.BlockedModules
	next, err := LocalizeComputer(Computer{}, asked, person, Administer)
	if err != nil || !administrators(ResolveComputer(next, person)) {
		t.Fatalf("locked for the person, imposed by the administrator: %+v %v", next, err)
	}
	// Given back by the administrator to the MDM's: his own left out.
	asked = ResolveComputer(next, person)
	asked.BeforeOpening, asked.USBFallbackOff, asked.BlockedModules = usbOff.withImposed(true).(*Setting[BeforeOpening]), fallbackOff.withImposed(true).(*Setting[bool]), modules.withImposed(true).(*Setting[[]string])
	back, err := LocalizeComputer(next, asked, person, Administer)
	if err != nil || back.BeforeOpening != nil || back.USBFallbackOff != nil || back.BlockedModules != nil || !given(ResolveComputer(back, person)) {
		t.Fatalf("lifted: %+v %v", back, err)
	}
	// Locked for everyone: refused in the administrator mode, kept by an
	// import.
	all := &MDMLayer[Computer]{Document: mdm, Locks: locks(LockAll)}
	shown = ResolveComputer(imposed, all)
	if !given(shown) {
		t.Fatalf("locked for everyone: %+v", shown)
	}
	for _, key := range keys {
		asked := shown
		switch key {
		case "beforeOpening":
			asked.BeforeOpening = imposed.BeforeOpening
		case "usbFallbackOff":
			asked.USBFallbackOff = imposed.USBFallbackOff
		case "blockedModules":
			asked.BlockedModules = imposed.BlockedModules
		}
		if _, err := LocalizeComputer(Computer{}, asked, all, Administer); !errors.Is(err, ErrLockedByOrganization) {
			t.Fatalf("%s locked for everyone changed: %v", key, err)
		}
		if next, err := LocalizeComputer(Computer{}, asked, all, Import); err != nil || !given(ResolveComputer(next, all)) {
			t.Fatalf("%s locked for everyone imported: %+v %v", key, next, err)
		}
	}
	// A configuration imposing all at once imposes them too.
	if n := (Computer{Imposed: true, BeforeOpening: usbOff, USBFallbackOff: fallbackOff, BlockedModules: modules}).Normalized(); !n.BeforeOpening.Imposed || !n.USBFallbackOff.Imposed || !n.BlockedModules.Imposed {
		t.Fatalf("all at once: %+v", n)
	}
	// Out of bounds, refused.
	if _, err := ParseComputer([]byte(`{"blockedModules":{"value":["USB"],"imposed":true}}`)); err == nil {
		t.Fatal("a module out of bounds read")
	}
}
