package devices_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/osixia/atoll/contracts/devices"
	"github.com/osixia/atoll/contracts/devices/devicestest"
)

type functions = []devices.Interface

var (
	storage  = devices.Interface{Class: 0x08, Subclass: 0x06, Protocol: 0x50}
	uas      = devices.Interface{Class: 0x08, Subclass: 0x06, Protocol: 0x62}
	modem    = devices.Interface{Class: 0x02, Subclass: 0x02, Protocol: 0x01}
	vendor   = devices.Interface{Class: 0xff}
	keyboard = devices.Interface{Class: 0x03, Subclass: 0x01, Protocol: 0x01}
	mouse    = devices.Interface{Class: 0x03, Subclass: 0x01, Protocol: 0x02}
	hid      = devices.Interface{Class: 0x03}
	control  = devices.Interface{Class: 0x0e, Subclass: 0x01}
	video    = devices.Interface{Class: 0x0e, Subclass: 0x02}
	sound    = devices.Interface{Class: 0x01, Subclass: 0x02}
	radio    = devices.Interface{Class: 0xe0, Subclass: 0x01, Protocol: 0x01}
	ethernet = devices.Interface{Class: 0x02, Subclass: 0x06}
)

// Every configuration counts, an islet choosing among them; the alternate
// settings of an honest device do not change its kind.
func TestParseUSBKind(t *testing.T) {
	webcam := functions{control}
	for range 40 {
		webcam = append(webcam, video, sound)
	}
	for _, c := range []struct {
		name           string
		configurations []functions
		want           string
	}{
		{"key", []functions{{storage}}, devices.KindStorage},
		{"key with a faster setting", []functions{{storage, uas}}, devices.KindStorage},
		{"key that hides a modem", []functions{{storage}, {modem}}, devices.KindNetwork},
		{"key that hides a function of its own", []functions{{storage}, {vendor}}, devices.KindUnknown},
		{"webcam, many settings", []functions{webcam}, devices.KindCamera},
		{"headset", []functions{{sound, sound, sound, hid}}, devices.KindAudio},
		{"headset of two versions", []functions{{sound}, {sound, hid}}, devices.KindAudio},
		{"keyboard and mouse", []functions{{keyboard, mouse}}, devices.KindKeyboard},
		{"keyboard with a function of its own", []functions{{keyboard}, {vendor}}, devices.KindKeyboard},
		{"security key", []functions{{hid}}, devices.KindOther},
		{"Bluetooth adapter", []functions{{radio, radio, radio, radio, radio, radio, radio}}, devices.KindAdapter},
		{"network card of two drivers", []functions{{vendor}, {ethernet}}, devices.KindNetwork},
		{"function of its own", []functions{{vendor}}, devices.KindUnknown},
	} {
		got, err := devices.ParseUSB(devicestest.Descriptors(c.configurations...))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if kind, _ := devices.USBKind(0, got); kind != c.want {
			t.Errorf("%s: %s, want %s", c.name, kind, c.want)
		}
	}
}

func TestParseUSBStrict(t *testing.T) {
	good := devicestest.Descriptors(functions{storage}, functions{keyboard})
	missing := devicestest.Descriptors(functions{storage})
	missing[17] = 2
	many := functions{}
	for i := range devices.MaxUSBFunctions + 1 {
		many = append(many, devices.Interface{Class: 0x08, Subclass: i})
	}
	for name, raw := range map[string][]byte{
		"empty":                   nil,
		"truncated":               good[:len(good)-1],
		"no device descriptor":    good[18:],
		"no configuration":        good[:18],
		"interface before":        append(slices.Clone(good[:18]), good[27:]...),
		"length zero":             append(slices.Clone(good), 0, 4),
		"short interface":         append(slices.Clone(good), 5, 4, 0, 0, 0),
		"a configuration missing": missing,
		"too many functions":      devicestest.Descriptors(many),
		"too long":                append(slices.Clone(good), make([]byte, 1<<17)...),
	} {
		if got, err := devices.ParseUSB(raw); err == nil {
			t.Errorf("%s: read as %v", name, got)
		}
	}
}

// Unreadable, a device goes to no islet, and what serves the computer still
// does.
func TestUSBFunctionsUnread(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		current functions
		want    string
	}{
		{functions{storage}, devices.KindUnreadable},
		{functions{control, video}, devices.KindUnreadable},
		{functions{keyboard, mouse}, devices.KindKeyboard},
		{functions{mouse}, devices.KindMouse},
		{functions{sound}, devices.KindAudio},
		{nil, devices.KindUnreadable},
	} {
		if kind, _ := devices.USBKind(0, devices.USBFunctions(dir, c.current)); kind != c.want {
			t.Errorf("%v: %s, want %s", c.current, kind, c.want)
		}
	}
	var many functions
	for i := range 100 {
		many = append(many, devices.Interface{Class: 0x08, Subclass: i})
	}
	if n := len(devices.USBFunctions(dir, many)); n > devices.MaxUSBFunctions {
		t.Errorf("%d functions", n)
	}
	if err := os.WriteFile(filepath.Join(dir, "descriptors"), devicestest.Descriptors(functions{storage}), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := devices.USBFunctions(dir, nil); len(got) != 1 || got[0] != storage {
		t.Errorf("read: %v", got)
	}
}
