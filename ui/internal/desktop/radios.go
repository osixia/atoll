package desktop

import (
	"errors"
	"log"
)

// The Wi-Fi, the cables and the Bluetooth the policy forbids
// (policy.Radios): osixia-atoll-agent keeps them off where a system VM holds them;
// where the computer drives them itself, the interface turns them off and
// refuses to turn them on, a limit of that mode. The choice of the person
// is not changed where osixia-atoll-agent holds them, and comes back when the
// policy allows them again.

var (
	errNoWiFi      = errors.New("Le Wi-Fi n’est pas autorisé sur cet ordinateur.")
	errNoCable     = errors.New("Les prises réseau ne sont pas autorisées sur cet ordinateur.")
	errNoBluetooth = errors.New("Le Bluetooth n’est pas autorisé sur cet ordinateur.")
	errAirplane    = errors.New("Le mode avion est imposé sur cet ordinateur.")
)

// keeper is a backend that tells whether the computer drives its cards and
// its Bluetooth itself (hostsettings.Host).
type keeper interface {
	Keeps() (cards, bluetooth bool)
}

// applyRadiosPolicy turns off what the policy forbids and the computer
// drives itself: at the first reading of the policy and at each change.
func (a *App) applyRadiosPolicy() {
	k, ok := a.Settings.(keeper)
	if !ok {
		return
	}
	cards, bluetooth := k.Keeps()
	r, s := a.policy().RadiosNow(), a.Settings.Snapshot()
	if cards && !r.WiFi && s.WiFiRadio.Present && s.WiFiRadio.Enabled {
		if err := a.Settings.SetWiFiEnabled(false); err != nil {
			log.Printf("policy: Wi-Fi: %v", err)
		}
	}
	if cards && !r.Cable {
		on := false
		for _, e := range s.Ethernet {
			on = on || e.Enabled
		}
		if on {
			if err := a.Settings.SetAllEthernetEnabled(false); err != nil {
				log.Printf("policy: cables: %v", err)
			}
		}
	}
	if bluetooth && !r.Bluetooth && s.Bluetooth.Present && s.Bluetooth.Enabled {
		if err := a.Settings.SetBluetoothEnabled(false); err != nil {
			log.Printf("policy: Bluetooth: %v", err)
		}
	}
}
