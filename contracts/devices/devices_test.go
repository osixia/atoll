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

const (
	braille = "usb:1234:9abc:"
	stick   = "usb:0781:5581:"
)

func block(kind string) Rule        { return Rule{Bus: BusUSB, Kind: kind} }
func allow(identity string) Rule    { return Rule{Bus: BusUSB, Identity: identity, Allowed: true} }
func blockOne(identity string) Rule { return Rule{Bus: BusUSB, Identity: identity} }

// The islet comes before every islet, then the device before its model and
// its kind; the person only blocks more than the policy.
func TestRefusal(t *testing.T) {
	for name, c := range map[string]struct {
		policy, person Places
		kind, identity string
		want           string
	}{
		"no rule":                         {kind: KindStorage, identity: stick + "A1"},
		"kind blocked":                    {policy: Places{All: Rules{block(KindStorage)}}, kind: KindStorage, identity: stick + "A1", want: KindOff},
		"model let in a kind blocked":     {policy: Places{All: Rules{block(KindStorage), allow(stick)}}, kind: KindStorage, identity: stick + "A1"},
		"device lost of a model let in":   {policy: Places{All: Rules{allow(stick), blockOne(stick + "A1")}}, kind: KindStorage, identity: stick + "A1", want: NotOffered},
		"device let in one islet":         {policy: Places{All: Rules{block(KindStorage)}, Islet: Rules{allow(stick + "A1")}}, kind: KindStorage, identity: stick + "A1"},
		"kind of the islet first":         {policy: Places{All: Rules{allow(stick + "A1")}, Islet: Rules{block(KindStorage)}}, kind: KindStorage, identity: stick + "A1", want: KindOff},
		"person cannot let in":            {policy: Places{All: Rules{block(KindStorage)}}, person: Places{Islet: Rules{allow(stick + "A1")}}, kind: KindStorage, identity: stick + "A1", want: KindOff},
		"person blocks more":              {policy: Places{All: Rules{allow(stick)}}, person: Places{All: Rules{blockOne(stick)}}, kind: KindStorage, identity: stick + "A1", want: NotOffered},
		"unknown":                         {kind: KindUnknown, identity: braille, want: NotRecognized},
		"unknown let in by the policy":    {policy: Places{All: Rules{allow(braille)}}, kind: KindUnknown, identity: braille + "7"},
		"unknown let in, islet blocks it": {policy: Places{All: Rules{allow(braille)}, Islet: Rules{blockOne(braille)}}, kind: KindUnknown, identity: braille, want: NotRecognized},
		"unknown let in, person blocks":   {policy: Places{All: Rules{allow(braille)}}, person: Places{All: Rules{blockOne(braille)}}, kind: KindUnknown, identity: braille, want: NotOffered},
		"unknown let in by the person":    {person: Places{All: Rules{allow(braille)}}, kind: KindUnknown, identity: braille, want: NotRecognized},
	} {
		if got := ToIslet(c.policy, c.person, c.kind, BusUSB, c.identity, false); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// Whatever the policy lets in.
	every := Places{All: Rules{allow(braille)}}
	for _, kind := range []string{KindNetwork, KindKeyboard, KindMouse, KindAudio, KindUPS, KindAdapter, KindDock, KindUnreadable} {
		if ToIslet(every, Places{}, kind, BusUSB, braille, false) == "" {
			t.Errorf("%s let in an islet", kind)
		}
	}
	// Bluetooth: phones follow the rules, a keyboard never, an unknown
	// device stays refused.
	const address = "bluetooth:AA:BB:CC:DD:EE:01"
	off := Places{All: Rules{{Bus: BusBluetooth, Kind: KindPhone}, {Bus: BusBluetooth, Identity: address, Allowed: true}}}
	if Refusal(off, Places{}, KindPhone, BusBluetooth, "bluetooth:AA:BB:CC:DD:EE:02", false) != KindOff || Refusal(off, Places{}, KindPhone, BusBluetooth, address, false) != "" ||
		Refusal(Places{}, Places{All: Rules{{Bus: BusBluetooth, Identity: address}}}, KindKeyboard, BusBluetooth, address, false) != "" ||
		Refusal(off, Places{}, KindUnknown, BusBluetooth, address, false) == "" {
		t.Error("Bluetooth")
	}
}

func TestRulesValidate(t *testing.T) {
	good := Rules{block(KindStorage), allow(braille), blockOne(stick + "A1"), {Bus: BusBluetooth, Kind: KindPhone, Allowed: true}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]Rules{
		"unknown kind as a whole": {{Bus: BusUSB, Kind: KindUnknown, Allowed: true}},
		"network":                 {{Bus: BusUSB, Kind: KindNetwork, Allowed: true}},
		"nothing named":           {{Bus: BusUSB, Allowed: true}},
		"identity":                {allow("usb:1234")},
		"other bus":               {{Bus: BusBluetooth, Identity: braille}},
		"twice the same":          {allow(braille), blockOne(braille)},
		"shown kind":              {{Bus: BusUSB, Identity: braille, Kind: "fantaisie"}},
	} {
		if bad.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if r := good.With(allow(stick + "A1")); len(r) != len(good) || r.Validate() != nil || len(r.Without(block(KindStorage))) != len(good)-1 {
		t.Errorf("with, without: %v", r)
	}
}

// A device whose only function is its maker's is unknown, and may be a UPS;
// one whose descriptors cannot be read is unreadable, never let in.
func TestUnreadable(t *testing.T) {
	vendor := Interface{Class: 0xff}
	if kind, _ := USBKind(0, []Interface{vendor, unestablished}); kind != KindUnknown || WithUPS(kind, true) != KindUPS {
		t.Fatalf("maker's function: %q", kind)
	}
	for _, i := range []Interface{vendor, {Class: classStorage}} {
		if kind, _ := USBKind(0, []Interface{i, unreadable}); kind != KindUnreadable {
			t.Fatalf("%v unread: %q", i, kind)
		}
	}
}
