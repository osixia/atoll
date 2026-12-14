package desktop

import (
	"testing"

	"github.com/osixia/atoll/ui/internal/preferences"
)

// The airplane mode turns the Wi-Fi and the Bluetooth off, and back as they
// were: a radio already off stays off when it ends.
func TestAirplaneModeRemembersTheRadios(t *testing.T) {
	a := &App{Preferences: preferences.Load(""), Settings: newRadios()}
	radios := func() (bool, bool) {
		s := a.Settings.Snapshot()
		return s.WiFiRadio.Enabled, s.Bluetooth.Enabled
	}
	if err := a.Settings.SetBluetoothEnabled(false); err != nil {
		t.Fatal(err)
	}
	if err := a.setAirplane(true); err != nil {
		t.Fatal(err)
	}
	if wifi, bluetooth := radios(); wifi || bluetooth || !a.Preferences.Airplane().On {
		t.Fatalf("on: Wi-Fi %t, Bluetooth %t, mode %+v", wifi, bluetooth, a.Preferences.Airplane())
	}
	if err := a.setAirplane(false); err != nil {
		t.Fatal(err)
	}
	if wifi, bluetooth := radios(); !wifi || bluetooth || a.Preferences.Airplane().On {
		t.Fatalf("off: Wi-Fi %t, Bluetooth %t, mode %+v", wifi, bluetooth, a.Preferences.Airplane())
	}
}

// Kept after a restart: the radios turned on meanwhile are turned off again.
func TestAirplaneModeLastsAfterARestart(t *testing.T) {
	a := &App{Preferences: preferences.Load(""), Settings: newRadios()}
	if err := a.Preferences.SetAirplane(preferences.Airplane{On: true, WiFi: true}); err != nil {
		t.Fatal(err)
	}
	// What keepAirplane does at the start, before it publishes the state.
	if err := a.radiosOff(); err != nil {
		t.Fatal(err)
	}
	if s := a.Settings.Snapshot(); s.WiFiRadio.Enabled || s.Bluetooth.Enabled {
		t.Fatalf("radios on after a restart in airplane mode: %+v %+v", s.WiFiRadio, s.Bluetooth)
	}
}

// Turning the Bluetooth on by hand ends the airplane mode; the Wi-Fi, on
// before it, stays off.
func TestRadioOnEndsTheAirplaneMode(t *testing.T) {
	a := &App{Preferences: preferences.Load(""), Settings: newRadios()}
	if err := a.setAirplane(true); err != nil {
		t.Fatal(err)
	}
	if ended, err := a.radioOn(true, a.Settings.SetBluetoothEnabled); err != nil || !ended {
		t.Fatalf("ended %t: %v", ended, err)
	}
	if s := a.Settings.Snapshot(); s.WiFiRadio.Enabled || !s.Bluetooth.Enabled || a.Preferences.Airplane().On {
		t.Fatalf("Wi-Fi %t, Bluetooth %t, mode %+v", s.WiFiRadio.Enabled, s.Bluetooth.Enabled, a.Preferences.Airplane())
	}
}
