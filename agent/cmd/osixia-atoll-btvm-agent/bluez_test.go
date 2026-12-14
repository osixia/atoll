package main

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

// A device pairs without comparing its code only when it declares itself
// an audio device, its services known, offering sound and nothing to type
// or click with.
func TestAudioOnly(t *testing.T) {
	props := func(icon string, resolved bool, uuids ...string) map[string]dbus.Variant {
		p := map[string]dbus.Variant{"Icon": dbus.MakeVariant(icon), "ServicesResolved": dbus.MakeVariant(resolved)}
		if uuids != nil {
			p["UUIDs"] = dbus.MakeVariant(uuids)
		}
		return p
	}
	sink, hid, hogp := service(0x110b), service(0x1124), "00001812-0000-1000-8000-00805F9B34FB"
	many := make([]string, maxServices+1)
	for i := range many {
		many[i] = sink
	}
	for _, c := range []struct {
		name  string
		props map[string]dbus.Variant
		want  bool
	}{
		{"speaker", props("audio-card", true, sink), true},
		{"headset", props("audio-headset", true, service(0x111e), service(0x110e)), true},
		{"services not known", props("audio-card", false, sink), false},
		{"no services", props("audio-card", true), false},
		{"no sound", props("audio-card", true, service(0x110e)), false},
		{"keyboard as a speaker", props("audio-card", true, sink, hid), false},
		{"low energy keyboard as a headset", props("audio-headset", true, hogp, sink), false},
		{"keyboard", props("input-keyboard", true, hid), false},
		{"phone", props("phone", true, sink), false},
		{"too many", props("audio-card", true, many...), false},
		{"wrong types", map[string]dbus.Variant{"Icon": dbus.MakeVariant(1), "ServicesResolved": dbus.MakeVariant("true"), "UUIDs": dbus.MakeVariant(sink)}, false},
	} {
		if got := audioOnly(c.props); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
