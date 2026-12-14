package desktop

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/preferences"
)

// keptRadios are radios the computer drives itself, no system VM holding
// them.
type keptRadios struct{ *radios }

func (keptRadios) Keeps() (cards, bluetooth bool) { return true, true }

func radiosPolicyApp(p policy.Policy, settings interface{}) *App {
	a := &App{Preferences: preferences.Load("")}
	switch s := settings.(type) {
	case keptRadios:
		a.Settings = s
	case *radios:
		a.Settings = s
	}
	a.policyKnown, a.documents.Policy = true, p
	return a
}

// Forbidden by the policy where the computer drives them, the radios go off
// and do not come back on; both forbidden, the airplane mode is imposed.
func TestRadiosForbiddenByThePolicy(t *testing.T) {
	off := &policy.Setting[policy.Permission]{Value: false, Imposed: true}
	a := radiosPolicyApp(policy.Policy{WiFi: off, Bluetooth: off}, keptRadios{newRadios()})
	a.applyRadiosPolicy()
	if s := a.Settings.Snapshot(); s.WiFiRadio.Enabled || s.Bluetooth.Enabled {
		t.Fatalf("still on: %+v %+v", s.WiFiRadio, s.Bluetooth)
	}
	api := &API{app: a}
	if api.SetWiFiEnabled(true) != errNoWiFi || api.SetBluetoothEnabled(true) != errNoBluetooth || api.ConnectWiFi("x", "") != errNoWiFi {
		t.Fatal("forbidden radio turned on")
	}
	if a.setAirplane(false) != errAirplane || !a.policyImposed().Airplane {
		t.Fatal("airplane mode imposed ended")
	}
	a.documents.Policy.Cable = off
	if api.SetAllEthernetEnabled(true) != errNoCable || api.SetEthernetEnabled("eno1", true) != errNoCable {
		t.Fatal("forbidden cable turned on")
	}
}

// Held by a system VM, osixia-atoll-agent keeps them off: the interface leaves the
// choice of the person as it is.
func TestRadiosOfAVMLeftToTheAgent(t *testing.T) {
	off := &policy.Setting[policy.Permission]{Value: false, Imposed: true}
	a := radiosPolicyApp(policy.Policy{WiFi: off}, newRadios())
	a.applyRadiosPolicy()
	if !a.Settings.Snapshot().WiFiRadio.Enabled {
		t.Fatal("choice of the person changed")
	}
}

// Only the Wi-Fi forbidden: the airplane mode ends, the Bluetooth back,
// the Wi-Fi left off.
func TestAirplaneModeEndsWithoutTheForbiddenRadio(t *testing.T) {
	a := radiosPolicyApp(policy.Policy{}, keptRadios{newRadios()})
	if err := a.setAirplane(true); err != nil {
		t.Fatal(err)
	}
	a.documents.Policy = policy.Policy{WiFi: &policy.Setting[policy.Permission]{Value: false, Imposed: true}}
	if err := a.setAirplane(false); err != nil {
		t.Fatal(err)
	}
	if s := a.Settings.Snapshot(); s.WiFiRadio.Enabled || !s.Bluetooth.Enabled {
		t.Fatalf("Wi-Fi %t, Bluetooth %t", s.WiFiRadio.Enabled, s.Bluetooth.Enabled)
	}
}
