package hostsettings

import (
	"context"
	"errors"

	"github.com/godbus/dbus/v5"
)

// HostPairing is osixia-atoll-agent, pairing agent of BlueZ while the host
// keeps its Bluetooth (ARCHITECTURE.md 10.4): it accepts only the pairing
// the person started from Osixia Atoll, for that device, which the rules do
// not refuse, and tells at its end why it rejected it, empty if it did not.
type HostPairing interface {
	StartHostPairing(ctx context.Context, address string) error
	EndHostPairing(ctx context.Context, address string) (string, error)
}

var errPairingUnavailable = errors.New("Le jumelage n’est pas possible pour le moment. Réessayez dans quelques secondes.")

// authFailed tells a pairing that failed on its authentication.
func authFailed(err error) bool {
	var dbusErr dbus.Error
	return errors.As(err, &dbusErr) && dbusErr.Name == "org.bluez.Error.AuthenticationFailed"
}

// devicePaired reads whether BlueZ holds the device paired.
func devicePaired(device dbus.BusObject) bool {
	v, err := device.GetProperty(bluezDevice + ".Paired")
	paired, _ := v.Value().(bool)
	return err == nil && paired
}
