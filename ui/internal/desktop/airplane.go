package desktop

import (
	"log"

	"github.com/osixia/atoll/ui/internal/preferences"
)

// setAirplane turns the airplane mode on: the Wi-Fi and the Bluetooth off,
// remembering which were on; or off: those turned on again, as they were.
// The wired network stays: a cable sends nothing. Turning the Wi-Fi or the
// Bluetooth on by hand ends it (radioOn).
func (a *App) setAirplane(on bool) error {
	radios := a.policy().RadiosNow()
	if !on && radios.AirplaneImposed() {
		return errAirplane
	}
	current := a.Preferences.Airplane()
	if on == current.On {
		return nil
	}
	s := a.Settings.Snapshot()
	if on {
		next := preferences.Airplane{On: true, WiFi: s.WiFiRadio.Present && s.WiFiRadio.Enabled, Bluetooth: s.Bluetooth.Present && s.Bluetooth.Enabled}
		if err := a.Preferences.SetAirplane(next); err != nil {
			return err
		}
		return a.radiosOff()
	}
	if err := a.Preferences.SetAirplane(preferences.Airplane{}); err != nil {
		return err
	}
	// Not those the policy forbids since.
	if current.WiFi && radios.WiFi && s.WiFiRadio.Present && !s.WiFiRadio.Enabled {
		if err := a.Settings.SetWiFiEnabled(true); err != nil {
			return err
		}
	}
	if current.Bluetooth && radios.Bluetooth && s.Bluetooth.Present && !s.Bluetooth.Enabled {
		return a.Settings.SetBluetoothEnabled(true)
	}
	return nil
}

// radiosOff turns off the radios the airplane mode keeps off.
func (a *App) radiosOff() error {
	s := a.Settings.Snapshot()
	if s.WiFiRadio.Present && s.WiFiRadio.Enabled {
		if err := a.Settings.SetWiFiEnabled(false); err != nil {
			return err
		}
	}
	if s.Bluetooth.Present && s.Bluetooth.Enabled {
		return a.Settings.SetBluetoothEnabled(false)
	}
	return nil
}

// keepAirplane turns the radios off again at the start, the airplane mode
// lasting after a restart of the computer.
func (a *App) keepAirplane() {
	if a.Preferences.Airplane().On {
		if err := a.radiosOff(); err != nil {
			log.Printf("airplane: %v", err)
		}
		a.publishAll()
	}
}

// radioOn turns the Wi-Fi or the Bluetooth on or off by hand. Turned on in
// airplane mode, it ends the airplane mode: one action for the person's
// intent, the plane no longer shown beside a radio on. Only that radio comes
// back; the other stays off, not as it was before the airplane mode. ended
// tells the airplane mode ended, for the caller to publish it.
func (a *App) radioOn(enabled bool, set func(bool) error) (ended bool, err error) {
	if err := set(enabled); err != nil {
		return false, err
	}
	if !enabled || !a.Preferences.Airplane().On {
		return false, nil
	}
	return true, a.Preferences.SetAirplane(preferences.Airplane{})
}
