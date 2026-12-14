package policy

import (
	"testing"

	"github.com/osixia/atoll/contracts/devices"
)

// The four parts of the rules of the devices, imposed for the computer,
// make one floor; never proposed, never a person's.
func TestPolicyDevices(t *testing.T) {
	p, err := Parse([]byte(`{"usbKindsOff":{"value":["usb/storage"],"imposed":true},"bluetoothKindsOff":{"value":["bluetooth/phone"],"imposed":true},
		"allowedDevices":{"value":[{"bus":"usb","identity":"usb:1050:0407:","name":"YubiKey"}],"imposed":true},
		"deniedDevices":{"value":[{"bus":"bluetooth","identity":"bluetooth:AA:BB:CC:DD:EE:FF","name":"Téléphone"}],"imposed":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	d := p.DevicesNow()
	if d == nil || !d.Imposed || len(d.Value.Off) != 2 || len(d.Value.Allow) != 1 || len(d.Value.Deny) != 1 {
		t.Fatalf("now: %+v", d)
	}
	if d.Value.Reason(devices.KindStorage, devices.BusUSB, "usb:0781:5567:1") == "" {
		t.Fatal("a key let through")
	}
	if (Policy{}).DevicesNow() != nil || (Policy{USBKindsOff: &Setting[[]string]{Value: []string{}, Imposed: true}}).DevicesNow() == nil {
		t.Fatal("given or not")
	}
	for _, bad := range []string{
		`{"usbKindsOff":{"value":["usb/storage"]}}`,
		`{"usbKindsOff":{"value":["bluetooth/phone"],"imposed":true}}`,
		`{"usbKindsOff":{"value":["usb/network"],"imposed":true}}`,
		`{"usbKindsOff":{"value":["usb/storage","usb/storage"],"imposed":true}}`,
		`{"allowedDevices":{"value":[{"bus":"usb","identity":"usb:1050","name":"x"}],"imposed":true}}`,
		`{"deniedDevices":{"value":[{"bus":"bluetooth","identity":"bluetooth:aa:bb","name":"x"}],"imposed":true}}`,
		`{"devices":{"value":{"off":[]},"imposed":true}}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestValidIdentity(t *testing.T) {
	for identity, want := range map[string]bool{"usb:1050:0407:": true, "usb:1050:0407:0012345": true, "usb:1050:0407:a b-c": true,
		"usb:1050:0407:a\x00": false, "usb:1050:0407:a\nb": false, "usb:105:0407:": false, "usb:1050:04G7:": false, "bluetooth:AA:BB:CC:DD:EE:FF": false} {
		if got := devices.ValidIdentity(devices.BusUSB, identity); got != want {
			t.Errorf("%q: %v", identity, got)
		}
	}
	if !devices.ValidIdentity(devices.BusBluetooth, "bluetooth:AA:BB:CC:DD:EE:FF") || devices.ValidIdentity(devices.BusBluetooth, "bluetooth:aa:bb:cc:dd:ee:ff") {
		t.Error("bluetooth address")
	}
}
