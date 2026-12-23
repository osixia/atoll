package settings

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/devices"
)

func TestAnnouncedName(t *testing.T) {
	for _, c := range []struct{ name, typeName, want string }{
		{"Clavier de confiance", "Stockage USB", "Clavier de confiance"}, // says another type: shown, never as the type
		{"Clavier", "Stockage USB", "Clavier"},
		{"", "Clavier", ""},
		{"\u200b \n", "Clavier", ""},
		{"---", "Clavier", ""},
		{"Clavier", "Clavier", ""},
		{"CLAVIER USB", "Clavier", ""},
		{"USB Device", "Périphérique USB", ""},
		{"Station d'accueil", "Station d’accueil", ""},
		{"Clavier 2", "Clavier", "Clavier 2"},
		{"Clé\x00\nde\u202e  Lucie", "Stockage USB", "Clé de Lucie"},
	} {
		if got := AnnouncedName(c.name, c.typeName); got != c.want {
			t.Errorf("%q as %s: got %q, want %q", c.name, c.typeName, got, c.want)
		}
	}
	if got := []rune(AnnouncedName(strings.Repeat("é", 5000), "Clavier")); len(got) != maxName || got[len(got)-1] != '…' {
		t.Errorf("long name: %d characters", len(got))
	}
}

func TestTypeName(t *testing.T) {
	for _, c := range []struct{ bus, kind, want string }{
		{BusUSB, KindStorage, "Stockage USB"}, {BusUSB, KindAudio, "Prise audio USB"}, {BusUSB, KindOther, "Périphérique USB"},
		{BusUSB, KindSecurityKey, "Clé de sécurité"}, {BusUSB, KindUnknown, "Périphérique USB"}, {BusUSB, "?", "Périphérique USB"},
		{BusBluetooth, KindKeyboard, "Clavier"}, {BusBluetooth, KindAudio, "Périphérique audio"}, {BusBluetooth, KindPhone, "Téléphone"},
		{BusBluetooth, KindUnknown, "Périphérique Bluetooth"},
	} {
		if got := TypeName(c.bus, c.kind); got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.bus, c.kind, got, c.want)
		}
	}
}

// The lists of rules name, in the page, a device that may be unplugged: with
// the same words (ui/frontend/src/lib/device-types.ts).
func TestTypeNamesOfThePage(t *testing.T) {
	raw, err := os.ReadFile("../../frontend/src/lib/device-types.ts")
	if err != nil {
		t.Fatal(err)
	}
	_, maps, _ := strings.Cut(string(raw), "const usb: ")
	usb, rest, _ := strings.Cut(maps, "const bluetooth: ")
	bluetooth, _, _ := strings.Cut(rest, "const typeName")
	names := func(text string) map[string]string {
		found := map[string]string{}
		for _, m := range regexp.MustCompile(`'?([a-z-]+)'?: '([^']+)'`).FindAllStringSubmatch(text, -1) {
			found[m[1]] = m[2]
		}
		return found
	}
	inUSB, inBluetooth := names(usb), names(bluetooth)
	for _, kind := range devices.ShownKinds {
		if got, want := inUSB[kind], TypeName(BusUSB, kind); got != want {
			t.Errorf("usb %s: the page says %q, want %q", kind, got, want)
		}
		got, ok := inBluetooth[kind]
		if !ok {
			got = inUSB[kind]
		}
		if want := TypeName(BusBluetooth, kind); got != want {
			t.Errorf("bluetooth %s: the page says %q, want %q", kind, got, want)
		}
	}
}

func TestLabelDevices(t *testing.T) {
	usb := func(id, name, announced string) Device {
		return Device{ID: id, Name: name, Announced: announced, Paired: true, Connected: true}
	}
	around := func(id, announced string) Device {
		return Device{ID: id, Name: "Périphérique audio", Announced: announced}
	}
	saved := func(id, announced string) Device {
		d := around(id, announced)
		d.Paired = true
		return d
	}
	const audio = "Périphérique audio (se présente comme : "
	for name, c := range map[string]struct {
		devices []Device
		want    []string
	}{
		"alone":           {[]Device{usb("a", "Stockage USB", "Clavier"), usb("b", "Clavier", "X")}, []string{"Stockage USB", "Clavier"}},
		"same type":       {[]Device{usb("a", "Stockage USB", "Rouge"), usb("b", "Stockage USB", "")}, []string{"Stockage USB (se présente comme : Rouge)", "Stockage USB"}},
		"around, told":    {[]Device{around("a", "Un"), around("b", "Deux")}, []string{audio + "Un)", audio + "Deux)"}},
		"around no noise": {[]Device{saved("a", "Un"), around("b", "Deux")}, []string{"Périphérique audio", audio + "Deux)"}},
		"both saved":      {[]Device{saved("a", "Un"), saved("b", "Deux")}, []string{audio + "Un)", audio + "Deux)"}},
	} {
		LabelDevices(c.devices)
		for i, d := range c.devices {
			if d.Label != c.want[i] {
				t.Errorf("%s: got %q, want %q", name, d.Label, c.want[i])
			}
		}
	}
}
