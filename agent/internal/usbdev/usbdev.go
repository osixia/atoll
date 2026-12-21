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
			SpeedKbps:    speed(text(dir, id, "speed")),
		}
		interfaces, _ := filepath.Glob(filepath.Join(dir, id+":*"))
		slices.Sort(interfaces)
		for _, i := range interfaces {
			dir, name := filepath.Dir(i), filepath.Base(i)
			d.Interfaces = append(d.Interfaces, &usbvmv1.Interface{Class: hex(dir, name, "bInterfaceClass"), Subclass: hex(dir, name, "bInterfaceSubClass"), Protocol: hex(dir, name, "bInterfaceProtocol")})
		}
		playback, capture := AudioPCMs(dir, id)
		d.Playback, d.Capture = len(playback) > 0, len(capture) > 0
		d.SecurityKey = len(FIDOHidraw(dir, id)) > 0
		devices = append(devices, d)
	}
	slices.SortFunc(devices, func(a, b *usbvmv1.Device) int { return strings.Compare(a.BusId, b.BusId) })
	return devices, nil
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
// bus/usb/devices) whose function is FIDO alone (IsFIDO): those of a
// security key, as hidraw0, ordered.
func FIDOHidraw(dir, id string) []string {
	descriptors, _ := filepath.Glob(filepath.Join(dir, id+":*", "*:*:*.*", "report_descriptor"))
	var names []string
	for _, d := range descriptors {
		raw, err := os.ReadFile(d)
		if err != nil || !IsFIDO(raw) {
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
// of USB devices the computer drives (IsFIDO), ordered: none while the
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
		if err != nil || !IsFIDO(raw) {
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

// fidoUsagePage and ctapHID are the usages of the FIDO function of a
// security key (FIDO CTAP, « USB HID »).
const (
	fidoUsagePage = 0xf1d0
	ctapHID       = 0x01
)

// IsFIDO tells whether a report descriptor declares the FIDO function
// alone: one application collection, of the usage CTAPHID of the page FIDO,
// without report numbers, as security keys do, whose reports then pass as
// they are. Anything else, a keyboard beside it, a descriptor cut short or
// a long item, is not.
func IsFIDO(rd []byte) bool {
	var page, usage uint32
	depth, applications, fido := 0, 0, false
	for i := 0; i < len(rd); {
		prefix := rd[i]
		if prefix == 0xfe {
			return false
		}
		size := int(prefix & 0x03)
		if size == 3 {
			size = 4
		}
		if i+1+size > len(rd) {
			return false
		}
		var data uint32
		for k := range size {
			data |= uint32(rd[i+1+k]) << (8 * k)
		}
		i += 1 + size
		switch prefix & 0xfc {
		case 0x04: // Usage Page
			page = data
		case 0x84: // Report ID
			return false
		case 0x08: // Usage
			if depth == 0 {
				usage = data
				if size == 4 {
					page, usage = data>>16, data&0xffff
				}
			}
		case 0xa0: // Collection
			if depth == 0 {
				applications++
				fido = data == 0x01 && page == fidoUsagePage && usage == ctapHID
			}
			depth++
		case 0xc0: // End Collection
			if depth == 0 {
				return false
			}
			depth--
		}
	}
	return depth == 0 && applications == 1 && fido
}
