package desktop

import (
	"testing"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/environments"
	"github.com/osixia/atoll/ui/internal/preferences"
)

func radiosPolicyApp(p policy.Policy) *App {
	a := &App{Preferences: preferences.Load(""), Settings: newRadios(), Environments: &environments.Manager{}}
	a.policyKnown, a.documents.Policy = true, p
	return a
}

// The interface refuses attempts to turn on forbidden radios. Applying
// the policy must not overwrite the choices of the person.
func TestRadiosForbiddenByThePolicy(t *testing.T) {
	off := &policy.Setting[policy.Permission]{Value: false, Imposed: true}
	a := radiosPolicyApp(policy.Policy{WiFi: off, Bluetooth: off})
	a.applyPolicy()
	if s := a.Settings.Snapshot(); !s.WiFiRadio.Enabled || !s.Bluetooth.Enabled {
		t.Fatalf("interface changed radio preferences: %+v %+v", s.WiFiRadio, s.Bluetooth)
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

// Only the Wi-Fi forbidden: the airplane mode ends, the Bluetooth back,
// the Wi-Fi left off.
func TestAirplaneModeEndsWithoutTheForbiddenRadio(t *testing.T) {
	a := radiosPolicyApp(policy.Policy{})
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
