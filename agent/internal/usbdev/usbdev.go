// Package usbdev lists the USB devices a Linux system sees, from sysfs: in
// the USB system VM, what its agent reports to osixia-atoll-agent.
package usbdev

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	kinds "github.com/osixia/atoll/contracts/devices"
)

// Scan lists the devices under sys (normally /sys), ordered by bus
// identifier. Root hubs are left out; other hubs are listed.
func Scan(sys string) ([]*usbvmv1.Device, error) {
	dir := filepath.Join(sys, "bus", "usb", "devices")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var devices []*usbvmv1.Device
	for _, e := range entries {
		id := e.Name()
		// "usb1" is a root hub, "1-2:1.0" an interface of the device "1-2".
		if strings.HasPrefix(id, "usb") || strings.Contains(id, ":") {
			continue
		}
		d := &usbvmv1.Device{
			BusId:        id,
			VendorId:     hex(dir, id, "idVendor"),
			ProductId:    hex(dir, id, "idProduct"),
			Manufacturer: text(dir, id, "manufacturer"),
			Product:      text(dir, id, "product"),
			Serial:       text(dir, id, "serial"),
			DeviceClass:  hex(dir, id, "bDeviceClass"),
			SpeedKbps:    Speed(dir, id),
			Number:       Number(dir, id),
		}
		interfaces, _ := filepath.Glob(filepath.Join(dir, id+":*"))
		slices.Sort(interfaces)
		current := make([]kinds.Interface, len(interfaces))
		for n, i := range interfaces {
			dir, name := filepath.Dir(i), filepath.Base(i)
			current[n] = kinds.Interface{Class: int(hex(dir, name, "bInterfaceClass")), Subclass: int(hex(dir, name, "bInterfaceSubClass")), Protocol: int(hex(dir, name, "bInterfaceProtocol"))}
		}
		d.Interfaces = Functions(filepath.Join(dir, id), current)
		playback, capture := AudioPCMs(dir, id)
		d.Playback, d.Capture = len(playback) > 0, len(capture) > 0
		d.SecurityKey = len(FIDOHidraw(dir, id)) > 0
		d.Ups = len(UPSHidraw(dir, id)) > 0
		devices = append(devices, d)
	}
	slices.SortFunc(devices, func(a, b *usbvmv1.Device) int { return strings.Compare(a.BusId, b.BusId) })
	return devices, nil
}

// Functions are the functions of the USB device of the directory dir, all it
// declares and not only those the kernel serves now, current
// (devices.USBFunctions).
func Functions(dir string, current []kinds.Interface) []*usbvmv1.Interface {
	var functions []*usbvmv1.Interface
	for _, i := range kinds.USBFunctions(dir, current) {
		functions = append(functions, &usbvmv1.Interface{Class: uint32(i.Class), Subclass: uint32(i.Subclass), Protocol: uint32(i.Protocol)})
	}
	return functions
}

// Number is the address of the device id under dir (a directory of
// /sys/bus/usb/devices), its bus then its device number, which the kernel
// draws anew each time a device is plugged in; 0 without it.
func Number(dir, id string) uint32 {
	bus, err1 := strconv.ParseUint(text(dir, id, "busnum"), 10, 16)
	device, err2 := strconv.ParseUint(text(dir, id, "devnum"), 10, 16)
	if err1 != nil || err2 != nil {
		return 0
	}
	return uint32(bus)<<16 | uint32(device)
}

// Identity is what the device id under dir (a directory of
// /sys/bus/usb/devices) declares of itself, read as Scan reads it: its
// vendor, its product and its serial number, empty without one.
func Identity(dir, id string) (vendor, product uint32, serial string) {
	return hex(dir, id, "idVendor"), hex(dir, id, "idProduct"), text(dir, id, "serial")
}

// text reads a string a device declares about itself, as osixia-atoll-agent accepts
// it: valid UTF-8, without control characters, of maxText bytes at most. A
// device declaring anything else must not make the whole inventory
// rejected.
func text(dir, id, attr string) string {
	b, err := os.ReadFile(filepath.Join(dir, id, attr))
	if err != nil {
		return ""
	}
	s := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, strings.ToValidUTF8(strings.TrimSpace(string(b)), ""))
	for len(s) > maxText {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return strings.TrimSpace(s)
}

// maxText bounds a declared string, as osixia-atoll-agent does.
const maxText = 255

func hex(dir, id, attr string) uint32 {
	v, _ := strconv.ParseUint(text(dir, id, attr), 16, 32)
	return uint32(v)
}

// Speed is the negotiated speed of the device id under dir (a directory of
// /sys/bus/usb/devices), in kbit/s; 0 when unknown.
func Speed(dir, id string) uint32 { return speed(text(dir, id, "speed")) }

// speed turns the sysfs speed in Mbit/s, "1.5" for a low-speed device, into
// kbit/s.
func speed(mbps string) uint32 {
	v, err := strconv.ParseFloat(mbps, 64)
	if err != nil || v < 0 || v > 1e6 {
		return 0
	}
	return uint32(v * 1000)
}

// PCMs lists the sound devices of the USB device id, as their sysfs names
// such as pcmC0D0p: direction "p" for playback, "c" for capture.
func PCMs(dir, id, direction string) []string {
	pcms, _ := filepath.Glob(filepath.Join(dir, id+":*", "sound", "card*", "pcmC*D*"+direction))
	names := make([]string, len(pcms))
	for i, p := range pcms {
		names[i] = filepath.Base(p)
	}
	slices.Sort(names)
	return names
}

// AudioPCMs reads both directions in one traversal. It must still inspect
// every device: vendor-specific audio can have no declared audio interface.
// No result is cached across scans or device removals.
func AudioPCMs(dir, id string) (playback, capture []string) {
	pcms, _ := filepath.Glob(filepath.Join(dir, id+":*", "sound", "card*", "pcmC*D*"))
	for _, p := range pcms {
		name := filepath.Base(p)
		switch {
		case strings.HasSuffix(name, "p"):
			playback = append(playback, name)
		case strings.HasSuffix(name, "c"):
			capture = append(capture, name)
		}
	}
	slices.Sort(playback)
	slices.Sort(capture)
	return playback, capture
}

// FIDOHidraw lists the hidraw nodes of the device id under dir (sysfs, its
// bus/usb/devices) whose function is FIDO alone (devices.IsFIDO): those of a
// security key, as hidraw0, ordered.
func FIDOHidraw(dir, id string) []string { return hidraw(dir, id, kinds.IsFIDO) }

// UPSHidraw lists the hidraw nodes of the device id under dir whose function
// is the one of a UPS (devices.IsUPS), ordered.
func UPSHidraw(dir, id string) []string { return hidraw(dir, id, kinds.IsUPS) }

// HIDRead tells whether the drivers have read each HID function of the
// device id under dir: until then, neither FIDOHidraw nor UPSHidraw tells.
func HIDRead(dir, id string) bool {
	interfaces, _ := filepath.Glob(filepath.Join(dir, id+":*"))
	for _, i := range interfaces {
		if hex(filepath.Dir(i), filepath.Base(i), "bInterfaceClass") != 0x03 {
			continue
		}
		if read, _ := filepath.Glob(filepath.Join(i, "*:*:*.*", "report_descriptor")); len(read) == 0 {
			return false
		}
	}
	return true
}

// hidraw lists the hidraw nodes of the device id under dir whose report
// descriptor is one, ordered.
func hidraw(dir, id string, is func([]byte) bool) []string {
	descriptors, _ := filepath.Glob(filepath.Join(dir, id+":*", "*:*:*.*", "report_descriptor"))
	var names []string
	for _, d := range descriptors {
		raw, err := os.ReadFile(d)
		if err != nil || !is(raw) {
			continue
		}
		nodes, _ := filepath.Glob(filepath.Join(filepath.Dir(d), "hidraw", "hidraw*"))
		for _, n := range nodes {
			names = append(names, filepath.Base(n))
		}
	}
	slices.Sort(names)
	return names
}

// HostKey is the FIDO function of a security key the computer drives
// itself, when it keeps its USB (ARCHITECTURE.md 11.6.5): its hidraw node,
// as hidraw2, its HID device, named anew at each plug, as
// 0003:1050:0407.0005, and its USB device, as 1-1.
type HostKey struct {
	Node, Device, USB string
}

// usbName is the name of a USB device in sysfs, as 1-1 or 3-2.4.
var usbName = regexp.MustCompile(`^[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3}){0,6}$`)

// HostFIDO lists the FIDO functions under class (sysfs, its class/hidraw)
// of USB devices the computer drives (devices.IsFIDO), ordered: none while the
// USB VM holds the controllers, left then without a driver of the
// computer. The virtual ones, as those osixia-atoll-agent declares by uhid, are
// left out.
func HostFIDO(class string) []HostKey {
	nodes, _ := filepath.Glob(filepath.Join(class, "hidraw*"))
	var keys []HostKey
	for _, n := range nodes {
		node := filepath.Base(n)
		if _, err := strconv.Atoi(strings.TrimPrefix(node, "hidraw")); err != nil || node == "hidraw" {
			continue
		}
		real, err := filepath.EvalSymlinks(n)
		if err != nil || strings.Contains(real, "/virtual/") {
			continue
		}
		device := filepath.Dir(filepath.Dir(real))
		if !strings.HasPrefix(filepath.Base(device), "0003:") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(device, "report_descriptor"))
		if err != nil || !kinds.IsFIDO(raw) {
			continue
		}
		usb := ""
		for _, part := range strings.Split(device, "/") {
			if usbName.MatchString(part) {
				usb = part
			}
		}
		if usb == "" {
			continue
		}
		keys = append(keys, HostKey{Node: node, Device: filepath.Base(device), USB: usb})
	}
	slices.SortFunc(keys, func(a, b HostKey) int { return strings.Compare(a.Node, b.Node) })
	return keys
}
