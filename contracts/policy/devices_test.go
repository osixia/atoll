package policy

import (
	"testing"

	"github.com/osixia/atoll/contracts/devices"
)

// The rules of the devices are imposed, for every islet and for one; they are
// never proposed.
func TestPolicyDevices(t *testing.T) {
	p, err := Parse([]byte(`{"deviceRules":{"value":[{"bus":"usb","kind":"storage","allowed":false},{"bus":"usb","identity":"usb:1234:9abc:","name":"Appareil","allowed":true}],"imposed":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	given := devices.Places{All: p.DevicesNow()}
	if devices.ToIslet(given, devices.Places{}, devices.KindStorage, devices.BusUSB, "usb:0781:5567:1", false) == "" ||
		devices.ToIslet(given, devices.Places{}, devices.KindUnknown, devices.BusUSB, "usb:1234:9abc:", false) != "" {
		t.Fatalf("rules: %+v", given)
	}
	if (Policy{}).DevicesNow() != nil {
		t.Fatal("rules without any given")
	}
	for _, bad := range []string{
		`{"deviceRules":{"value":[{"bus":"usb","kind":"storage","allowed":false}]}}`,
		`{"deviceRules":{"value":[{"bus":"usb","kind":"network","allowed":true}],"imposed":true}}`,
		`{"deviceRules":{"value":[{"bus":"usb","kind":"unknown","allowed":true}],"imposed":true}}`,
		`{"deviceRules":{"value":[{"bus":"usb","kind":"storage","allowed":true},{"bus":"usb","kind":"storage","allowed":false}],"imposed":true}}`,
		`{"deviceRules":{"value":[{"bus":"usb","identity":"usb:1050","allowed":true}],"imposed":true}}`,
		`{"usbKindsOff":{"value":["usb/storage"],"imposed":true}}`,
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
