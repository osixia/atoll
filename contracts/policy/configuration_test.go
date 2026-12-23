package policy

import (
	"errors"
	"slices"
	"testing"
)

// The configuration of the computer reads strictly, never a setting of a
// person; the Bluetooth before the opening, let in without it.
func TestParseComputer(t *testing.T) {
	for data, ok := range map[string]bool{
		`{}`: true,
		`{"publicName":{"value":"PC-1","imposed":true},"bluetoothBeforeOpening":{"value":false}}`: true,
		`{"bluetoothBeforeOpening":false}`:  false,
		`{"keyboardLayout":{"value":"fr"}}`: false,
		`{"publicName":{"value":" PC"}}`:    false,
		`{} {}`:                             false,
	} {
		if _, err := ParseComputer([]byte(data)); (err == nil) != ok {
			t.Errorf("%s: %v", data, err)
		}
	}
	if !(Computer{}).BluetoothBeforeOpeningOn() {
		t.Fatal("without configuration, the keyboards and mice wait")
	}
	c, err := ParseComputer([]byte(`{"bluetoothBeforeOpening":{"value":false,"imposed":true}}`))
	if err != nil || c.BluetoothBeforeOpeningOn() {
		t.Fatalf("Bluetooth off: %+v, %v", c.BluetoothBeforeOpening, err)
	}
	// The USB is no setting: what still forbids it is refused.
	if _, err := ParseComputer([]byte(`{"beforeOpening":{"value":{"usbOff":true}}}`)); err == nil {
		t.Fatal("the USB forbidden before the opening read")
	}
}

// What the computer lets in before the opening and its forbidden modules,
// imposed or by default as every setting: the MDM locks
// each at its three levels; the administrator imposes over a lock for the
// person, changes and lifts what he imposed, never what is locked for
// everyone.
func TestComputerSettingsImposedOrDefault(t *testing.T) {
	off := &Setting[bool]{Value: false}
	modules := &Setting[[]string]{Value: []string{"usb_storage"}}
	mdm := Computer{BluetoothBeforeOpening: off, BlockedModules: modules}
	imposed := Computer{
		BluetoothBeforeOpening: &Setting[bool]{Value: true, Imposed: true},
		BlockedModules:         &Setting[[]string]{Value: []string{"firewire_core"}, Imposed: true},
	}
	given := func(c Computer) bool {
		return !c.BluetoothBeforeOpeningOn() && slices.Equal(c.Modules(), []string{"usb_storage"})
	}
	administrators := func(c Computer) bool {
		return c.BluetoothBeforeOpeningOn() && slices.Equal(c.Modules(), []string{"firewire_core"})
	}
	keys := []string{"bluetoothBeforeOpening", "blockedModules"}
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
	byDefault := Computer{BluetoothBeforeOpening: &Setting[bool]{Value: true}, BlockedModules: &Setting[[]string]{Value: []string{"firewire_core"}}}
	if c := ResolveComputer(byDefault, person); !given(c) || !c.BluetoothBeforeOpening.Imposed || c.Locked["blockedModules"] != LockPerson {
		t.Fatalf("locked for the person, a default of the administrator: %+v", c)
	}
	shown := ResolveComputer(Computer{}, person)
	asked := shown
	asked.BluetoothBeforeOpening, asked.BlockedModules = imposed.BluetoothBeforeOpening, imposed.BlockedModules
	next, err := LocalizeComputer(Computer{}, asked, person, Administer)
	if err != nil || !administrators(ResolveComputer(next, person)) {
		t.Fatalf("locked for the person, imposed by the administrator: %+v %v", next, err)
	}
	// Given back by the administrator to the MDM's: his own left out.
	asked = ResolveComputer(next, person)
	asked.BluetoothBeforeOpening, asked.BlockedModules = off.withImposed(true).(*Setting[bool]), modules.withImposed(true).(*Setting[[]string])
	back, err := LocalizeComputer(next, asked, person, Administer)
	if err != nil || back.BluetoothBeforeOpening != nil || back.BlockedModules != nil || !given(ResolveComputer(back, person)) {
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
		case "bluetoothBeforeOpening":
			asked.BluetoothBeforeOpening = imposed.BluetoothBeforeOpening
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
	if n := (Computer{Imposed: true, BluetoothBeforeOpening: off, BlockedModules: modules}).Normalized(); !n.BluetoothBeforeOpening.Imposed || !n.BlockedModules.Imposed {
		t.Fatalf("all at once: %+v", n)
	}
	// Out of bounds, refused.
	if _, err := ParseComputer([]byte(`{"blockedModules":{"value":["USB"],"imposed":true}}`)); err == nil {
		t.Fatal("a module out of bounds read")
	}
}
