package devices

import "testing"

// A device of the USB VM: an input relayed that tells nothing more is a
// mouse, a network adapter is one whatever it declares, a hub stays a hub.
func TestVMUSBKind(t *testing.T) {
	hid := []Interface{{Class: classHID}}
	storage := []Interface{{Class: classStorage}}
	for _, c := range []struct {
		interfaces     []Interface
		input, network bool
		want           string
	}{
		{hid, true, false, KindMouse},
		{hid, false, false, KindOther},
		{storage, true, false, KindStorage},
		{storage, false, true, KindNetwork},
	} {
		if got, hub := VMUSBKind(0, c.interfaces, c.input, c.network); hub || got != c.want {
			t.Fatalf("%+v: %q (hub %v), want %q", c, got, hub, c.want)
		}
	}
	if _, hub := VMUSBKind(classHub, nil, true, true); !hub {
		t.Fatal("hub not told")
	}
}

func TestBluetoothKind(t *testing.T) {
	for icon, want := range map[string]string{"audio-headset": KindAudio, "input-keyboard": KindKeyboard, "input-tablet": KindMouse, "phone": KindPhone, "computer": KindComputer, "": KindUnknown} {
		if got := BluetoothKind(icon); got != want {
			t.Fatalf("%q: %q, want %q", icon, got, want)
		}
	}
}

// Phones in Bluetooth serve the computer but follow the rules; a keyboard
// never does; an unknown device is refused whatever they say.
func TestRefusal(t *testing.T) {
	off := Rules{Off: []string{KindKey(BusBluetooth, KindPhone)}}
	if off.Refusal(KindPhone, BusBluetooth, "bluetooth:AA", false) == "" {
		t.Fatal("phone turned off let through")
	}
	if (Rules{}).Refusal(KindPhone, BusBluetooth, "bluetooth:AA", false) != "" {
		t.Fatal("phone refused without rules")
	}
	deny := Rules{Deny: []Ref{{Bus: BusBluetooth, Identity: "bluetooth:AA"}}}
	if deny.Refusal(KindKeyboard, BusBluetooth, "bluetooth:AA", false) != "" {
		t.Fatal("the rules refuse a keyboard of the computer")
	}
	if (Rules{}).Refusal(KindUnknown, BusBluetooth, "bluetooth:AA", false) == "" {
		t.Fatal("unknown device let through")
	}
}

func TestHardenAndWithin(t *testing.T) {
	floor := Rules{Off: []string{KindKey(BusUSB, KindStorage)}, Deny: []Ref{{Bus: BusBluetooth, Identity: "bluetooth:AA"}},
		Allow: []Ref{{Bus: BusUSB, Identity: "usb:0781:"}}}
	mine := Rules{Off: []string{KindKey(BusUSB, KindPrinter)}, Allow: []Ref{{Bus: BusUSB, Identity: "usb:0781:5581:A1"}, {Bus: BusUSB, Identity: "usb:046d:"}}}
	h := floor.Harden(mine)
	if len(h.Off) != 2 || len(h.Deny) != 1 || len(h.Allow) != 1 || h.Allow[0].Identity != "usb:0781:5581:A1" {
		t.Fatalf("hardened: %+v", h)
	}
	if !h.Within(floor) || mine.Within(floor) {
		t.Fatal("within the floor")
	}
	// No device in common: the floor's, never every device.
	other := floor.Harden(Rules{Allow: []Ref{{Bus: BusUSB, Identity: "usb:046d:"}}})
	if len(other.Allow) != 1 || other.Allow[0].Identity != "usb:0781:" {
		t.Fatalf("no device in common: %+v", other.Allow)
	}
	for _, r := range []Rules{h, other} {
		if r.Reason(KindOther, BusUSB, "usb:9999:0001:") == "" || r.Reason(KindStorage, BusUSB, "usb:0781:5581:A1") == "" {
			t.Fatalf("looser than the floor: %+v", r)
		}
	}
	if !(Rules{}).Within(Rules{}) || (Rules{}).Within(floor) {
		t.Fatal("within without rules")
	}
}
