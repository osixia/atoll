package desktop

import "errors"

// The agent enforces the policy whether the computer or a system VM
// holds the radios. The interface only explains a refused request.
var (
	errNoWiFi      = errors.New("Le Wi-Fi n’est pas autorisé sur cet ordinateur.")
	errNoCable     = errors.New("Les prises réseau ne sont pas autorisées sur cet ordinateur.")
	errNoBluetooth = errors.New("Le Bluetooth n’est pas autorisé sur cet ordinateur.")
	errAirplane    = errors.New("Le mode avion est imposé sur cet ordinateur.")
)
