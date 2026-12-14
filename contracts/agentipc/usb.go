package agentipc

import (
	"path/filepath"
)

// USBSockets holds the sockets osixia-atoll-agent opens to the session for the
// devices of the USB system VM given to an environment (ACTION_USB_ATTACH).
const USBSockets = "/run/osixia-atoll/usb"

// USBSocket is the socket of the device busID of the USB VM.
func USBSocket(busID string) string {
	return filepath.Join(USBSockets, busID+".sock")
}

// EnvironmentDomain is the libvirt domain of the VM of the environment id.
func EnvironmentDomain(id string) string { return "osixia-atoll-" + id }

// AudioSockets holds the sockets osixia-atoll-agent opens to the session for the
// sound cards of the USB system VM: the raw sound played on one, and that of
// its microphone (usbvm.Audio*).
const AudioSockets = "/run/osixia-atoll/audio"

// AudioSocket is the socket of the sound card of the device busID of the USB
// VM, for direction "play" or "record".
func AudioSocket(busID, direction string) string {
	return filepath.Join(AudioSockets, busID+"."+direction+".sock")
}

// BuilderEnvironment is reserved for one creation session at a time.
const BuilderEnvironment = "builder"
