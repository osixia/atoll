package hostsettings

import (
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/devices"

	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	ID       string
	Identity string
	// Name is its type, Announced the name it gives itself (settings.Device).
	Name      string
	Announced string
	Kind      string
	// SecurityKey: shown as a security key (settings.Device).
	SecurityKey bool
	Bus         string
	Paired      bool
	Connected   bool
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
		var current []devices.Interface
		subdirs, _ := os.ReadDir(dir)
		for _, s := range subdirs {
			if !strings.HasPrefix(s.Name(), e.Name()+":") {
				continue
			}
			sub := filepath.Join(dir, s.Name())
			current = append(current, devices.Interface{Class: hexFile(sub, "bInterfaceClass"), Subclass: hexFile(sub, "bInterfaceSubClass"), Protocol: hexFile(sub, "bInterfaceProtocol")})
		}
		// By all it declares, as osixia-atoll-agent does (contracts/devices).
		kind, hub := devices.USBKind(hexFile(dir, "bDeviceClass"), devices.USBFunctions(dir, current))
		if hub {
			continue
		}
		vendor, product := textFile(dir, "idVendor"), textFile(dir, "idProduct")
		kind = devices.WithUPS(kind, hasHID(dir, e.Name(), devices.IsUPS))
		shown := devices.ShownKind(kind, hasHID(dir, e.Name(), devices.IsFIDO))
		name, announced := usbNames(shown, textFile(dir, "product"))
		mark := agentipc.HostUSBMark(root, e.Name())
		items = append(items, item{ID: "usb-" + agentipc.USBRef(e.Name(), mark), Identity: strings.Join([]string{"usb", vendor, product, textFile(dir, "serial")}, ":"),
			Name: name, Announced: announced, Kind: kind, SecurityKey: shown == settings.KindSecurityKey, Bus: settings.BusUSB, Paired: true, Connected: true,
			Address: settings.USBAddress{Bus: decimalFile(dir, "busnum"), Device: decimalFile(dir, "devnum"), Mark: mark}})
	}
	return items, nil
}

// hasHID tells whether the kernel reads in the USB device id of the
// directory dir a HID function whose report descriptor is one: that of a
// security key, of a UPS.
func hasHID(dir, id string, is func([]byte) bool) bool {
	descriptors, _ := filepath.Glob(filepath.Join(dir, id+":*", "*:*:*.*", "report_descriptor"))
	return slices.ContainsFunc(descriptors, func(path string) bool {
		raw, err := os.ReadFile(path)
		return err == nil && is(raw)
	})
}

// usbNames names a USB device by its type, then by what it declares, whose
// spaces often come as underscores.
func usbNames(kind, product string) (name, announced string) {
	name = settings.TypeName(settings.BusUSB, kind)
	return name, settings.AnnouncedName(strings.ReplaceAll(product, "_", " "), name)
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
