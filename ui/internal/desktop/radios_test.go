package desktop

import "github.com/osixia/atoll/ui/internal/settings"

// radios simulates the settings of the computer for the tests: a Wi-Fi and
// a Bluetooth, on at first. The methods the tests do not use are left to the
// embedded nil Backend, which fails if one is called.
type radios struct {
	settings.Backend
	wifi, bluetooth bool
}

func newRadios() *radios { return &radios{wifi: true, bluetooth: true} }

func (r *radios) Snapshot() settings.Snapshot {
	return settings.Snapshot{WiFiRadio: settings.WiFiRadio{Present: true, Enabled: r.wifi}, Bluetooth: settings.Bluetooth{Present: true, Enabled: r.bluetooth}}
}
func (r *radios) SetWiFiEnabled(on bool) error      { r.wifi = on; return nil }
func (r *radios) SetBluetoothEnabled(on bool) error { r.bluetooth = on; return nil }
func (r *radios) NetworkLevel(string) settings.NetworkLevel {
	return settings.NetworkNone
}
func (r *radios) PeripheralLevel(string, string) settings.PeripheralLevel {
	return settings.PeripheralNone
}

func (r *radios) Harden(settings.Hardening) error { return nil }
