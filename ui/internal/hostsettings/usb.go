package hostsettings

import (
	"github.com/osixia/atoll/contracts/devices"

	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/osixia/atoll/ui/internal/kernelevent"
	"github.com/osixia/atoll/ui/internal/settings"
)

// usbRoot lists the USB devices the kernel knows; reading it needs no
// privilege.
const usbRoot = "/sys/bus/usb/devices"

// usbDevicePattern matches device directories such as 1-6 or 3-1.4, not
// root hubs (usb1) nor interfaces (1-6:1.0).
var usbDevicePattern = regexp.MustCompile(`^\d+-\d+(\.\d+)*$`)

// item is a device found on a bus, before the policy and the attribution.
// Identity is what the device declares about itself (vendor, product,
// serial or address): it remembers the environment of last use, never grants
// anything (ARCHITECTURE.md 10.4).
type item struct {
	ID        string
	Identity  string
	Name      string
	Kind      string
	Bus       string
	Paired    bool
	Connected bool
	// RSSI is optional on Bluetooth; nil never means a strong zero-dBm signal.
	RSSI *int16
	Bars int
	// Address is where a USB device is plugged.
	Address settings.USBAddress
	// Input is whether the keyboards and mice of a device of the USB system VM
	// reach the host (VMDevice).
	Input    string
	Code     string
	Typed    string
	Failures int
	// PairingCode is the code a Bluetooth device asks the person to type on it
	// while it pairs, PairingEntered the digits typed (ARCHITECTURE.md 11.6.4).
	PairingCode    string
	PairingEntered int
	// PairingConfirm: the device shows PairingCode too, the person compares.
	PairingConfirm bool
	// WiFi: a network adapter of Wi-Fi, which stays idle.
	WiFi bool
	// Lend and LendReason: its lending to the computer (VMDevice), kept
	// to be lent without question when LendRemembered, as LendIdentity.
	Lend, LendReason string
	LendRemembered   bool
	LendIdentity     string
	// Streaming: a camera that sends images now (VMDevice).
	Streaming bool
}

type usbInterface struct{ class, subclass, protocol int }

// scanUSB lists the plugged USB devices, without hubs.
func scanUSB(root string) ([]item, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var items []item
	for _, e := range entries {
		if !usbDevicePattern.MatchString(e.Name()) {
			continue
		}
		dir := filepath.Join(root, e.Name())
		var interfaces []usbInterface
		subdirs, _ := os.ReadDir(dir)
		for _, s := range subdirs {
			if !strings.HasPrefix(s.Name(), e.Name()+":") {
				continue
			}
			sub := filepath.Join(dir, s.Name())
			interfaces = append(interfaces, usbInterface{hexFile(sub, "bInterfaceClass"), hexFile(sub, "bInterfaceSubClass"), hexFile(sub, "bInterfaceProtocol")})
		}
		kind, hub := usbKind(hexFile(dir, "bDeviceClass"), interfaces)
		if hub {
			continue
		}
		vendor, product := textFile(dir, "idVendor"), textFile(dir, "idProduct")
		name := settings.DisplayName(strings.ReplaceAll(textFile(dir, "product"), "_", " "), usbFallbackName(kind, vendor, product))
		items = append(items, item{ID: "usb-" + e.Name(), Identity: strings.Join([]string{"usb", vendor, product, textFile(dir, "serial")}, ":"),
			Name: name, Kind: kind, Bus: settings.BusUSB, Paired: true, Connected: true,
			Address: settings.USBAddress{Bus: decimalFile(dir, "busnum"), Device: decimalFile(dir, "devnum")}})
	}
	return items, nil
}

// usbFallbackName names a device that declares no name by what it is, or,
// when its kind tells nothing, by its vendor and product numbers: two such
// devices stay apart, and one added later shows.
func usbFallbackName(kind, vendor, product string) string {
	if name, ok := kindNames[kind]; ok {
		return name
	}
	return fmt.Sprintf("Périphérique USB %s:%s", vendor, product)
}

var kindNames = map[string]string{
	settings.KindStorage: "Stockage USB", settings.KindSmartcard: "Lecteur de carte à puce", settings.KindPrinter: "Imprimante",
	settings.KindKeyboard: "Clavier", settings.KindMouse: "Souris", settings.KindNetwork: "Carte réseau",
	settings.KindAudio: "Prise audio USB", settings.KindCamera: "Caméra", settings.KindAdapter: "Adaptateur Bluetooth", settings.KindDock: "Station d’accueil",
}

// usbKind derives the kind from the interface classes, as osixia-atoll-agent does
// (contracts/devices).
func usbKind(deviceClass int, interfaces []usbInterface) (kind string, hub bool) {
	shared := make([]devices.Interface, len(interfaces))
	for i, it := range interfaces {
		shared[i] = devices.Interface{Class: it.class, Subclass: it.subclass, Protocol: it.protocol}
	}
	return devices.USBKind(deviceClass, shared)
}

func textFile(dir, name string) string {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func decimalFile(dir, name string) int {
	v, err := strconv.Atoi(textFile(dir, name))
	if err != nil {
		return -1
	}
	return v
}

func hexFile(dir, name string) int {
	v, err := strconv.ParseUint(textFile(dir, name), 16, 8)
	if err != nil {
		return -1
	}
	return int(v)
}

// isUSB tells whether a uevent concerns a USB device: plugged in,
// unplugged, or taken by another driver.
func isUSB(event []byte) bool { return kernelevent.Has(event, "SUBSYSTEM=usb") }

// WakeUSB reads the USB devices again: those of the VMs changed (agent).
func (h *Host) WakeUSB() {
	h.mu.Lock()
	wake := h.usbWake
	h.mu.Unlock()
	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}
