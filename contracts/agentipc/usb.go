package agentipc

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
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

// A USB device goes between the interface and osixia-atoll-agent by a
// reference: its bus identifier, "@", then the mark of its plugging, which
// another device on the same socket, or the same one plugged in again,
// never has. What is asked with a reference is for that device alone
// (ARCHITECTURE.md 11.1). The mark of a device of the USB VM is drawn by
// osixia-atoll-agent; that of a device of the computer comes from what its
// kernel says of it (HostUSBRef).
var usbMark = regexp.MustCompile(`^[0-9a-f]{16}$`)

// USBRef is the reference of the device busID plugged in as mark.
func USBRef(busID, mark string) string { return busID + "@" + mark }

// CutUSBRef gives the bus identifier, or the address, and the mark of ref;
// the mark is empty when ref has none, or not a valid one.
func CutUSBRef(ref string) (busID, mark string) {
	busID, mark, _ = strings.Cut(ref, "@")
	if !usbMark.MatchString(mark) {
		mark = ""
	}
	return busID, mark
}

// HostUSBMark is the mark of the device busID under root, a directory such
// as /sys/bus/usb/devices: its address, new at each plugging in, and what it
// declares; empty without it.
func HostUSBMark(root, busID string) string {
	hash := sha256.New()
	for _, name := range []string{"busnum", "devnum", "idVendor", "idProduct", "serial"} {
		data, err := os.ReadFile(filepath.Join(root, busID, name))
		if err != nil && name != "serial" {
			return ""
		}
		hash.Write([]byte(strings.TrimSpace(string(data)) + "\x00"))
	}
	return hex.EncodeToString(hash.Sum(nil)[:8])
}
